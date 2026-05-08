import hashlib
import socket
import struct
import argparse
import os
import sys
import json
import time
import tracemalloc
from benmark_logger import TransactionLogger
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from pqc_core import PQCKEM, HybridEncryption, PQCDSA
except ImportError:
    print("[!] Critical Error: 'pqc_core' module not found.")
    sys.exit(1)

PINNED_PROXY_HASH = "0546f97e57faefbfd17ec1491f1f9e537d7460413a53e14ce17e72da19931cbc"
#bc
def send_msg(sock, msg):
    sock.sendall(struct.pack('>I', len(msg)) + msg)

def recvall(sock, n):
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet: return None
        data.extend(packet)
    return bytes(data)

def recv_msg(sock):
    raw_msglen = recvall(sock, 4)
    if not raw_msglen: return None
    msglen = struct.unpack('>I', raw_msglen)[0]
    return recvall(sock, msglen)

def execute_vault_command(target_host, target_port, action, filename, data_dir, crypto_mode="hybrid"):
    logger = TransactionLogger()
    tracemalloc.start()
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        client_socket.connect((target_host, target_port))
        
        # Header req
        header = json.dumps({
            "action": action.upper(), 
            "filename": filename, 
            "crypto_mode": crypto_mode
        }).encode('utf-8')
        send_msg(client_socket, header)

        t_keygen_ms = t_handshake_ms = t_enc_ms = t_dec_ms = pub_key_size = sig_size = ciphertext_expansion = 0
        suite_name = security_level = ""
        shared_secret = b''
        t_handshake_start = time.perf_counter()

        # Phase 1: Initiate connection
        if crypto_mode == "classical":
            suite_name, security_level = "Classical", "128-bit"
            t_keygen_start = time.perf_counter()
            client_priv_x25519 = X25519PrivateKey.generate()
            client_pub_x25519 = client_priv_x25519.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            t_keygen_ms = (time.perf_counter() - t_keygen_start) * 1000
            pub_key_size = len(client_pub_x25519)
            
            send_msg(client_socket, client_pub_x25519)
            server_pub_x25519_bytes = recv_msg(client_socket)
            shared_secret = client_priv_x25519.exchange(X25519PublicKey.from_public_bytes(server_pub_x25519_bytes))

        elif crypto_mode == "hybrid":
            suite_name, security_level = "Hybrid", "Defense-in-Depth"
            t_keygen_start = time.perf_counter()
            client_priv_x25519 = X25519PrivateKey.generate()
            client_pub_x25519 = client_priv_x25519.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            
            kem_client = PQCKEM()
            client_pub_kem, _ = kem_client.generate_keypair()
            t_keygen_ms = (time.perf_counter() - t_keygen_start) * 1000
            pub_key_size = len(client_pub_x25519) + len(client_pub_kem)

            # Send hybrid public to Proxy
            send_msg(client_socket, client_pub_x25519)
            send_msg(client_socket, client_pub_kem)

            # Receive response from Proxy
            server_pub_x25519_bytes = recv_msg(client_socket)
            ciphertext_kem = recv_msg(client_socket)
            server_verify_key = recv_msg(client_socket) 
            signature = recv_msg(client_socket)
            sig_size = len(signature)
            
            # TRUST ANCHOR PINNING
            received_hash = hashlib.sha256(server_verify_key).hexdigest()
            if received_hash != PINNED_PROXY_HASH:
                raise ConnectionError(f"ZTA ALERT: Trust Anchor Pinning FAILED!\nExpected: {PINNED_PROXY_HASH}\nGot: {received_hash}")
            print("[+] Trust Anchor Verified. Identity Confirmed.")

            # Authenticate digital signaturesML-DSA
            dsa_verifier = PQCDSA()
            if not dsa_verifier.verify_signature(server_pub_x25519_bytes + ciphertext_kem, signature, server_verify_key):
                raise ConnectionError("INVALID HYBRID SIGNATURE!")

            # Hybrid Key Derivation
            ss_classical = client_priv_x25519.exchange(X25519PublicKey.from_public_bytes(server_pub_x25519_bytes))
            ss_pqc = kem_client.decapsulate_secret(ciphertext_kem)
            shared_secret = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=b"hybrid-vault-key"
            ).derive(ss_classical + ss_pqc)

        else: # Pure PQC Mode
            suite_name, security_level = "PQC", "NIST Level 3"
            t_keygen_start = time.perf_counter()
            kem_client = PQCKEM()
            public_key_kem, _ = kem_client.generate_keypair()
            t_keygen_ms = (time.perf_counter() - t_keygen_start) * 1000
            pub_key_size = len(public_key_kem)
            
            send_msg(client_socket, public_key_kem)
            server_verify_key = recv_msg(client_socket)
            signature = recv_msg(client_socket)
            ciphertext_kem = recv_msg(client_socket)
            sig_size = len(signature)

            # TRUST ANCHOR PINNING
            received_hash = hashlib.sha256(server_verify_key).hexdigest()
            if received_hash != PINNED_PROXY_HASH:
                raise ConnectionError(f"ZTA ALERT: Trust Anchor Pinning FAILED!\nExpected: {PINNED_PROXY_HASH}\nGot: {received_hash}")

            dsa_verifier = PQCDSA()
            if not dsa_verifier.verify_signature(ciphertext_kem, signature, server_verify_key):
                raise ConnectionError("INVALID PQC SIGNATURE!")
            shared_secret = kem_client.decapsulate_secret(ciphertext_kem)

        t_handshake_ms = (time.perf_counter() - t_handshake_start) * 1000
        cipher = HybridEncryption(shared_secret)
        file_size = 0

        # Phase 2: UPLOAD/DOWNLOAD/LIST

        if action.lower() == "upload":
            filepath = os.path.join(data_dir, filename)
            if not os.path.exists(filepath):
                print(f"[!] File not found: {filepath}")
                return
            file_size = os.path.getsize(filepath)
            with open(filepath, 'rb') as f:
                raw_data = f.read()

            t_enc_start = time.perf_counter()
            nonce, encrypted_data = cipher.encrypt_data(raw_data)
            t_enc_ms = (time.perf_counter() - t_enc_start) * 1000
            
            payload = nonce + encrypted_data
            ciphertext_expansion = len(payload) - file_size
            send_msg(client_socket, payload)
            print(f"[*] Uploaded '{filename}' successfully.")

        elif action.lower() == "download":
            filepath = os.path.join(data_dir, filename)
            status = recv_msg(client_socket).decode('utf-8')
            if "ERROR" in status:
                print(f"[!] Server Error: {status}")
                return
            
            payload = recv_msg(client_socket)
            nonce, encrypted_file_data = payload[:12], payload[12:]
            
            t_dec_start = time.perf_counter()
            decrypted_data = cipher.decrypt_data(nonce, encrypted_file_data)
            t_dec_ms = (time.perf_counter() - t_dec_start) * 1000
            
            file_size = len(decrypted_data)
            with open(filepath, 'wb') as f:
                f.write(decrypted_data)
            print(f"[*] Downloaded '{filename}' successfully.")

        elif action.lower() == "list":
            status = recv_msg(client_socket).decode('utf-8')
            if "ERROR" in status: return []
            
            payload = recv_msg(client_socket)
            decrypted_data = cipher.decrypt_data(payload[:12], payload[12:])
            return json.loads(decrypted_data.decode('utf-8'))

        # BENCHMARK
        current_ram, peak_ram = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        
        if action.lower() != "list":
            logger.log_transaction(
                action, filename, file_size, suite_name, security_level,
                pub_key_size, sig_size, ciphertext_expansion, t_keygen_ms, 
                t_handshake_ms, t_enc_ms, t_dec_ms, (peak_ram / 1024)
            )

    except Exception as e:
        error_msg = str(e)
        print(f"[!] Processing Error: {error_msg}")
        
        if any(keyword in error_msg for keyword in ["ZTA ALERT", "Pinning FAILED", "Network error"]):
            print("\n" + "="*50)
            print("[!] CRITICAL SECURITY ALERT: Untrusted Identity or MitM Detected.")
            print("[-] Connection ABORTED immediately to prevent Data Leakage.")
            print("="*50 + "\n")
            raise RuntimeError(f"CRITICAL ZTA ALERT: {error_msg}") 
            
        raise RuntimeError(f"Normal Error: {error_msg}")
    finally:
        client_socket.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PQC Vault Enterprise Client")
    parser.add_argument("--action", choices=['upload', 'download', 'list'], required=True)
    parser.add_argument("--target", required=True, help="Host:Port (e.g., localhost:8080)")
    parser.add_argument("--file", default="dummy.txt", help="Target filename")
    parser.add_argument("--dir", default="/app/data", help="Local data directory")
    parser.add_argument("--crypto_mode", choices=['classical', 'pqc', 'hybrid'], default='hybrid')
    args = parser.parse_args()

    try:
        host, port = args.target.split(':')
        result = execute_vault_command(host, int(port), args.action, args.file, args.dir, args.crypto_mode)
        if args.action == "list":
            print("\n--- Vault File List ---")
            print(json.dumps(result, indent=2))
    except ValueError:
        print("[!] Invalid target format. Use Host:Port")
