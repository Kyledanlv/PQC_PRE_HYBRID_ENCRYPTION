import hashlib
import socket, struct, argparse, os, sys, json
import threading
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from pqc_core import PQCKEM, HybridEncryption, PQCDSA
except ImportError:
    print("[!] Critical Error: 'pqc_core' module not found.")
    sys.exit(1)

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

def load_or_generate_identity_key(dsa_proxy, key_path="/app/data/proxy_identity"):
    pub_file, priv_file = key_path + "_pub.bin", key_path + "_priv.bin"
    if os.path.exists(pub_file) and os.path.exists(priv_file):
        with open(pub_file, 'rb') as f: proxy_verify_key = f.read()
        with open(priv_file, 'rb') as f: proxy_sign_key = f.read()
        dsa_proxy.sig.secret_key = proxy_sign_key
    else:
        proxy_verify_key, proxy_sign_key = dsa_proxy.generate_sig_keypair()
        with open(pub_file, 'wb') as f: f.write(proxy_verify_key)
        with open(priv_file, 'wb') as f: f.write(proxy_sign_key)

    print(f"[!] TRUST ANCHOR PINNING HASH: {hashlib.sha256(proxy_verify_key).hexdigest()}")
    return proxy_verify_key, proxy_sign_key

def handle_client_connection(client_conn, addr, dsa_proxy, proxy_verify_key, backend_host, backend_port):
    try:
        header_bytes = recv_msg(client_conn)
        if not header_bytes: return
        header = json.loads(header_bytes.decode('utf-8'))
        action, filename, crypto_mode = header['action'].upper(), header['filename'], header.get('crypto_mode', 'pqc')

        shared_secret = b''

        # --- Client-Proxy Handshake ---
        if crypto_mode == "classical":
            client_pk_bytes = recv_msg(client_conn)
            proxy_priv_x = X25519PrivateKey.generate()
            proxy_pub_x = proxy_priv_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            send_msg(client_conn, proxy_pub_x)
            shared_secret = proxy_priv_x.exchange(X25519PublicKey.from_public_bytes(client_pk_bytes))

        elif crypto_mode == "hybrid":
            client_pub_x, client_pub_kem = recv_msg(client_conn), recv_msg(client_conn)
            proxy_priv_x = X25519PrivateKey.generate()
            proxy_pub_x = proxy_priv_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

            kem_proxy = PQCKEM()
            proxy_ct_kem, ss_pqc = kem_proxy.encapsulate_secret(client_pub_kem)
            ss_classical = proxy_priv_x.exchange(X25519PublicKey.from_public_bytes(client_pub_x))
            shared_secret = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"hybrid-vault-key").derive(ss_classical + ss_pqc)

            signature = dsa_proxy.sign_message(proxy_pub_x + proxy_ct_kem)
            for packet in [proxy_pub_x, proxy_ct_kem, proxy_verify_key, signature]:
                send_msg(client_conn, packet)

        else:
            kem_pk_client = recv_msg(client_conn)
            kem_proxy = PQCKEM()
            proxy_ct_kem, shared_secret = kem_proxy.encapsulate_secret(kem_pk_client)
            signature = dsa_proxy.sign_message(proxy_ct_kem)
            for packet in [proxy_verify_key, signature, proxy_ct_kem]:
                send_msg(client_conn, packet)

        cipher = HybridEncryption(shared_secret)

        # --- Proxy-Backend Ephemeral Handshake ---
        backend_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend_conn.connect((backend_host, backend_port))

        internal_kem = PQCKEM()
        pk_internal, sk_internal = internal_kem.generate_keypair()
        send_msg(backend_conn, pk_internal)
        ct_from_backend = recv_msg(backend_conn)

        internal_session_key = internal_kem.decapsulate_secret(ct_from_backend)
        internal_cipher = HybridEncryption(internal_session_key)

        # --- Routing ---
        if action == "UPLOAD":
            payload = recv_msg(client_conn)
            plaintext_data = cipher.decrypt_data(payload[:12], payload[12:])
            internal_nonce, internal_enc = internal_cipher.encrypt_data(plaintext_data)

            send_msg(backend_conn, header_bytes)
            send_msg(backend_conn, internal_nonce + internal_enc)
            print(f"[*] Offloaded '{filename}' to Backend via Ephemeral Tunnel.")

        elif action in ["DOWNLOAD", "LIST"]:
            send_msg(backend_conn, header_bytes)

            raw_status = recv_msg(backend_conn)
            if not raw_status: raise ConnectionError("Backend dropped connection.")
            status_from_backend = raw_status.decode('utf-8')

            if status_from_backend == "SUCCESS":
                internal_payload = recv_msg(backend_conn)
                plaintext_data = internal_cipher.decrypt_data(internal_payload[:12], internal_payload[12:])
                nonce, enc_data = cipher.encrypt_data(plaintext_data)

                send_msg(client_conn, b"SUCCESS")
                send_msg(client_conn, nonce + enc_data)
            else:
                send_msg(client_conn, raw_status)

        backend_conn.close()
    except Exception as e:
        print(f"[!] Proxy Stream Error ({addr}): {e}")
    finally:
        client_conn.close()

def start_pqc_proxy(listen_host="0.0.0.0", listen_port=5000, backend_host="127.0.0.1", backend_port=5002):
    proxy_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy_socket.bind((listen_host, listen_port))
    proxy_socket.listen(5)

    print("[*] Initializing Proxy Edge Identity Key (ML-DSA)...")
    dsa_proxy = PQCDSA()
    proxy_verify_key, proxy_sign_key = load_or_generate_identity_key(dsa_proxy)
    print(f"[+] PQC Proxy Offloader active on {listen_host}:{listen_port}")

    while True:
        client_conn, addr = proxy_socket.accept()
        threading.Thread(
            target=handle_client_connection,
            args=(client_conn, addr, dsa_proxy, proxy_verify_key, backend_host, backend_port),
            daemon=True
        ).start()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PQC Proxy Edge Offloader")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--backend_host", default="127.0.0.1")
    parser.add_argument("--backend_port", type=int, default=5002)
    args = parser.parse_args()
    start_pqc_proxy(args.host, args.port, args.backend_host, args.backend_port)
