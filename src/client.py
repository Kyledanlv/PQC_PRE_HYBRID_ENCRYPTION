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
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from pqc_core import PQCKEM, HybridEncryption, PQCDSA
except ImportError:
    print("[!] Critical Error: 'pqc_core' module not found.")
    sys.exit(1)

PINNED_PROXY_HASH = "0546f97e57faefbfd17ec1491f1f9e537d7460413a53e14ce17e72da19931cbc"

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
    if not tracemalloc.is_tracing():
        tracemalloc.start()
    t_e2e_start = time.perf_counter()
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    try:
        client_socket.connect((target_host, target_port))
        
        header = json.dumps({
            "action": action.upper(), 
            "filename": filename, 
            "crypto_mode": crypto_mode
        }).encode('utf-8')
        send_msg(client_socket, header)

        t_keygen_ms = t_handshake_ms = t_enc_ms = t_dec_ms = pub_key_size = sig_size = ciphertext_expansion = 0
        suite_name = security_level = ""
        shared_secret = b''

        # --- KEY EXCHANGE ---
        if crypto_mode == "classical":
            suite_name, security_level = "Classical", "128-bit"
            t_keygen_start = time.perf_counter()
            client_priv_x25519 = X25519PrivateKey.generate()
            client_pub_x25519 = client_priv_x25519.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            t_keygen_ms = (time.perf_counter() - t_keygen_start) * 1000
            pub_key_size = len(client_pub_x25519)
            
            t_handshake_start = time.perf_counter()
            send_msg(client_socket, client_pub_x25519)
            server_pub_x25519_bytes = recv_msg(client_socket)
            shared_secret = client_priv_x25519.exchange(X25519PublicKey.from_public_bytes(server_pub_x25519_bytes))
            t_handshake_ms = (time.perf_counter() - t_handshake_start) * 1000

        elif crypto_mode == "hybrid":
            suite_name, security_level = "Hybrid", "Defense-in-Depth"
            t_keygen_start = time.perf_counter()
            client_priv_x25519 = X25519PrivateKey.generate()
            client_pub_x25519 = client_priv_x25519.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            
            kem_client = PQCKEM()
            client_pub_kem, _ = kem_client.generate_keypair()
            t_keygen_ms = (time.perf_counter() - t_keygen_start) * 1000
            pub_key_size = len(client_pub_x25519) + len(client_pub_kem)
            
            t_handshake_start = time.perf_counter()
            send_msg(client_socket, client_pub_x25519)
            send_msg(client_socket, client_pub_kem)

            server_pub_x25519_bytes = recv_msg(client_socket)
            ciphertext_kem = recv_msg(client_socket)
            server_verify_key = recv_msg(client_socket) 
            signature = recv_msg(client_socket)
            sig_size = len(signature)
            
            received_hash = hashlib.sha256(server_verify_key).hexdigest()
            if received_hash != PINNED_PROXY_HASH:
                raise ConnectionError(f"ZTA ALERT: Trust Anchor Pinning FAILED!\nExpected: {PINNED_PROXY_HASH}\nGot: {received_hash}")
            
            dsa_verifier = PQCDSA()
            if not dsa_verifier.verify_signature(server_pub_x25519_bytes + ciphertext_kem, signature, server_verify_key):
                raise ConnectionError("INVALID HYBRID SIGNATURE!")

            ss_classical = client_priv_x25519.exchange(X25519PublicKey.from_public_bytes(server_pub_x25519_bytes))
            ss_pqc = kem_client.decapsulate_secret(ciphertext_kem)
            shared_secret = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"hybrid-vault-key").derive(ss_classical + ss_pqc)
            t_handshake_ms = (time.perf_counter() - t_handshake_start) * 1000

        else:
            suite_name, security_level = "PQC", "NIST Level 3"
            t_keygen_start = time.perf_counter()
            kem_client = PQCKEM()
            public_key_kem, _ = kem_client.generate_keypair()
            t_keygen_ms = (time.perf_counter() - t_keygen_start) * 1000
            pub_key_size = len(public_key_kem)
            
            t_handshake_start = time.perf_counter()
            send_msg(client_socket, public_key_kem)
            server_verify_key = recv_msg(client_socket)
            signature = recv_msg(client_socket)
            ciphertext_kem = recv_msg(client_socket)
            sig_size = len(signature)

            received_hash = hashlib.sha256(server_verify_key).hexdigest()
            if received_hash != PINNED_PROXY_HASH:
                raise ConnectionError(f"ZTA ALERT: Trust Anchor Pinning FAILED!\nExpected: {PINNED_PROXY_HASH}\nGot: {received_hash}")

            dsa_verifier = PQCDSA()
            if not dsa_verifier.verify_signature(ciphertext_kem, signature, server_verify_key):
                raise ConnectionError("INVALID PQC SIGNATURE!")
            shared_secret = kem_client.decapsulate_secret(ciphertext_kem)
            t_handshake_ms = (time.perf_counter() - t_handshake_start) * 1000

        # truncate 32 first bytes of shared key for AES-GCM usage
        aes_session_key = shared_secret[:32]
        file_size = 0

        # --- DATA STREAMING ---
        if action.lower() == "upload":
            filepath = os.path.join(data_dir, filename)
            if not os.path.exists(filepath):
                print(f"[!] File not found: {filepath}")
                return
            
            file_size = os.path.getsize(filepath)
            nonce = os.urandom(12)
            tag_size = 16
            
            #calculate exact payload size
            payload_size = 12 + file_size + tag_size
            ciphertext_expansion = payload_size - file_size
            
            # Send payload size to acknowledge server
            client_socket.sendall(struct.pack('>I', payload_size))
            client_socket.sendall(nonce)

            # Initiate encrypted status model
            encryptor = Cipher(algorithms.AES(aes_session_key), modes.GCM(nonce)).encryptor()

            t_enc_start = time.perf_counter()
            with open(filepath, 'rb') as f:
                while True:
                    chunk = f.read(4 * 1024 * 1024)
                    if not chunk: break
                    ct_chunk = encryptor.update(chunk)
                    if ct_chunk:
                        client_socket.sendall(ct_chunk)
            
            encryptor.finalize()
            client_socket.sendall(encryptor.tag)
            
            t_enc_ms = (time.perf_counter() - t_enc_start) * 1000
            print(f"[*] Uploaded '{filename}' successfully (Stream O(1)).")

        elif action.lower() == "download":
            filepath = os.path.join(data_dir, filename)
            status_msg = recv_msg(client_socket)
            
            if not status_msg:
                raise RuntimeError("ZTA ALERT: Server closed connection unexpectedly (Possible Tamper Abort)")
            status = status_msg.decode('utf-8')
            if status != "SUCCESS":
                reason = status.split('|')[1] if '|' in status else status
                raise RuntimeError(reason)

            raw_msglen = recvall(client_socket, 4)
            if not raw_msglen: raise RuntimeError("Network drop during stream init.")
            payload_size = struct.unpack('>I', raw_msglen)[0]

            nonce = recvall(client_socket, 12)
            decryptor = Cipher(algorithms.AES(aes_session_key), modes.GCM(nonce)).decryptor()

            data_size = payload_size - 12 - 16
            bytes_read = 0

            t_dec_start = time.perf_counter()
            with open(filepath, 'wb') as f:
                while bytes_read < data_size:
                    read_len = min(4 * 1024 * 1024, data_size - bytes_read)
                    ct_chunk = recvall(client_socket, read_len)
                    if not ct_chunk: raise RuntimeError("Incomplete cipher stream.")
                    
                    pt_chunk = decryptor.update(ct_chunk)
                    f.write(pt_chunk)
                    bytes_read += len(ct_chunk)
                
                tag = recvall(client_socket, 16)
                decryptor.finalize_with_tag(tag)
                
            t_dec_ms = (time.perf_counter() - t_dec_start) * 1000
            file_size = os.path.getsize(filepath)
            print(f"[*] Downloaded '{filename}' successfully (Stream O(1)).")

        elif action.lower() == "list":
            status = recv_msg(client_socket).decode('utf-8')
            if "ERROR" in status: return []
            
            payload = recv_msg(client_socket)
            nonce, encrypted_data = payload[:12], payload[12:]
            
            decryptor = Cipher(algorithms.AES(aes_session_key), modes.GCM(nonce)).decryptor()
            decrypted_data = decryptor.update(encrypted_data[:-16]) + decryptor.finalize_with_tag(encrypted_data[-16:])
            return json.loads(decrypted_data.decode('utf-8'))

        current_ram, peak_ram = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        t_e2e_ms = (time.perf_counter() - t_e2e_start) * 1000
        
        if action.lower() != "list":
            logger.log_transaction(
                action, filename, file_size, suite_name, security_level,
                pub_key_size, sig_size, ciphertext_expansion, t_keygen_ms, 
                t_handshake_ms, t_enc_ms, t_dec_ms, t_e2e_ms, (peak_ram / 1024)
            )

    except Exception as e:
        msg = str(e)
        for p in ["Normal Error: ", "Vault Error: ", "SECURITY_ALERT: ", "RuntimeError: ", "SECURITY ALERT: ", "Error: "]:
            if msg.startswith(p): msg = msg[len(p):].strip()

        security_keywords = ["ZTA ALERT", "Pinning FAILED", "INTEGRITY", "CRITICAL", "InvalidTag"]
        if any(k in msg for k in security_keywords) or isinstance(e, ValueError):
            final_err = f"[SECURITY] Tampering Detected: {msg}"
        else:
            final_err = msg

        print(f"[!] System Log: {final_err}")
        raise RuntimeError(final_err)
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
