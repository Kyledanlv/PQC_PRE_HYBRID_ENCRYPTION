import socket, struct, argparse, os, sys, json
import threading
import hashlib

try:
    from pqc_core import PQCKEM, PQCDSA, HybridEncryption
    from crypto_stream import stream_encrypt_file, stream_decrypt_file
except ImportError:
    print("[!] Critical Error: Missing 'pqc_core' or 'crypto_stream' modules.")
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

def load_or_generate_vault_keys(kem_engine, dsa_engine, storage_dir):
    paths = [os.path.join(storage_dir, f) for f in ["vault_kem_pub.bin", "vault_kem_priv.bin", "vault_dsa_pub.bin", "vault_dsa_priv.bin"]]
    if all(os.path.exists(p) for p in paths):
        with open(paths[0], 'rb') as f: vault_pub_kem = f.read()
        with open(paths[1], 'rb') as f: kem_engine.kem.secret_key = f.read()
        with open(paths[2], 'rb') as f: vault_verify_key = f.read()
        with open(paths[3], 'rb') as f: dsa_engine.sig.secret_key = f.read()
        print("[*] Loaded existing Backend Vault Master Keys.")
    else:
        vault_pub_kem, priv_kem = kem_engine.generate_keypair()
        vault_verify_key, priv_dsa = dsa_engine.generate_sig_keypair()
        for p, data in zip(paths, [vault_pub_kem, priv_kem, vault_verify_key, priv_dsa]):
            with open(p, 'wb') as f: f.write(data)
        print("[*] Generated NEW Backend Vault Master Keys.")
    return vault_pub_kem, vault_verify_key

def handle_proxy_connection(proxy_conn, addr, vault_kem, vault_dsa, vault_pub_kem, vault_verify_key, storage_dir):
    try:
        # --- Internal Ephemeral Handshake ---
        proxy_kem_pk = recv_msg(proxy_conn)
        if not proxy_kem_pk: return

        internal_kem = PQCKEM()
        ct_internal, internal_session_key = internal_kem.encapsulate_secret(proxy_kem_pk)
        send_msg(proxy_conn, ct_internal)
        internal_cipher = HybridEncryption(internal_session_key)

        # --- Process Command ---
        header_bytes = recv_msg(proxy_conn)
        if not header_bytes: return
        header = json.loads(header_bytes.decode('utf-8'))
        action, filename = header['action'].upper(), header['filename']
        base_filepath = os.path.join(storage_dir, filename)

        if action == "UPLOAD":
            payload = recv_msg(proxy_conn)
            plaintext_data = internal_cipher.decrypt_data(payload[:12], payload[12:])
            
            temp_filepath = base_filepath + ".tmp"
            enc_filepath = base_filepath + ".enc"
            meta_filepath = base_filepath + ".meta"

            with open(temp_filepath, 'wb') as f: f.write(plaintext_data)
            encapsulated_aes_key, aes_key = vault_kem.encapsulate_secret(vault_pub_kem)
            
            ct_hash = stream_encrypt_file(temp_filepath, enc_filepath, aes_key)
            digital_signature = vault_dsa.sign_message(ct_hash + encapsulated_aes_key)

            with open(meta_filepath, 'wb') as f:
                f.write(struct.pack('>I', len(digital_signature)))
                f.write(digital_signature)
                f.write(struct.pack('>I', len(encapsulated_aes_key)))
                f.write(encapsulated_aes_key)

            os.remove(temp_filepath)
            print(f"[#] STORAGE SECURED: '{filename}' wrapped.")

        elif action == "DOWNLOAD":
            enc_filepath, meta_filepath = base_filepath + ".enc", base_filepath + ".meta"
            if not os.path.exists(enc_filepath) or not os.path.exists(meta_filepath):
                send_msg(proxy_conn, b"ERROR|FILE_NOT_FOUND")
                return

            with open(meta_filepath, 'rb') as f: meta_data = f.read()
            sig_len = struct.unpack('>I', meta_data[:4])[0]
            offset = 4
            digital_signature = meta_data[offset:offset+sig_len]
            kem_len = struct.unpack('>I', meta_data[offset+sig_len:offset+sig_len+4])[0]
            encapsulated_aes_key = meta_data[offset+sig_len+4:offset+sig_len+4+kem_len]

            sha256 = hashlib.sha256()
            with open(enc_filepath, 'rb') as f:
                while chunk := f.read(4 * 1024 * 1024): sha256.update(chunk)
            
            if not vault_dsa.verify_signature(sha256.digest() + encapsulated_aes_key, digital_signature, vault_verify_key):
                send_msg(proxy_conn, b"ERROR|INTEGRITY_VIOLATION")
                return

            aes_key = vault_kem.decapsulate_secret(encapsulated_aes_key)
            temp_filepath = base_filepath + ".tmp"
            stream_decrypt_file(enc_filepath, temp_filepath, aes_key)
            
            with open(temp_filepath, 'rb') as f: plaintext_data = f.read()
            os.remove(temp_filepath)
            
            nonce, enc_data = internal_cipher.encrypt_data(plaintext_data)
            send_msg(proxy_conn, b"SUCCESS")
            send_msg(proxy_conn, nonce + enc_data)

        elif action == "LIST":
            files_info = []
            for f in os.listdir(storage_dir):
                if f.endswith(".enc"):
                    fp = os.path.join(storage_dir, f)
                    if os.path.isfile(fp):
                        files_info.append({"name": f[:-4], "size": os.path.getsize(fp)})

            plaintext_json = json.dumps(files_info).encode('utf-8')
            nonce, enc_data = internal_cipher.encrypt_data(plaintext_json)
            
            send_msg(proxy_conn, b"SUCCESS")
            send_msg(proxy_conn, nonce + enc_data)

    except Exception as e:
        print(f"[!] Backend Error ({addr}): {e}")
    finally:
        proxy_conn.close()

def start_backend_storage(listen_host="127.0.0.1", listen_port=5002, storage_dir="/app/data"):
    os.makedirs(storage_dir, exist_ok=True)
    vault_kem, vault_dsa = PQCKEM(), PQCDSA()
    vault_pub_kem, vault_verify_key = load_or_generate_vault_keys(vault_kem, vault_dsa, storage_dir)

    backend_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    backend_socket.bind((listen_host, listen_port))
    backend_socket.listen(5)
    print(f"[+] Backend Storage Engine active on {listen_host}:{listen_port}")
    
    while True:
        proxy_conn, addr = backend_socket.accept()
        threading.Thread(
            target=handle_proxy_connection,
            args=(proxy_conn, addr, vault_kem, vault_dsa, vault_pub_kem, vault_verify_key, storage_dir),
            daemon=True
        ).start()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Backend Storage (Zero-Trust Vault)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5002)
    parser.add_argument("--dir", default="/app/data")
    args = parser.parse_args()
    start_backend_storage(listen_host=args.host, listen_port=args.port, storage_dir=args.dir)
