import os
import struct
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK_SIZE = 4 * 1024 * 1024

def stream_encrypt_file(input_filepath, output_filepath, aes_key):
    nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(aes_key), modes.GCM(nonce)).encryptor()
    sha256_hash = hashlib.sha256()

    with open(input_filepath, 'rb') as f_in, open(output_filepath, 'wb') as f_out:
        f_out.write(nonce)
        sha256_hash.update(nonce)
        while True:
            chunk = f_in.read(CHUNK_SIZE)
            if not chunk: break

            ct_chunk = encryptor.update(chunk)
            f_out.write(ct_chunk)
            sha256_hash.update(ct_chunk)
        encryptor.finalize()
        tag = encryptor.tag
        f_out.write(tag)
        sha256_hash.update(tag)

    return sha256_hash.digest()

def stream_decrypt_file(input_filepath, output_filepath, aes_key):
    with open(input_filepath, 'rb') as f_in:
        nonce = f_in.read(12)
        decryptor = Cipher(algorithms.AES(aes_key), modes.GCM(nonce)).decryptor()
        file_size = os.path.getsize(input_filepath)
        payload_size = file_size - 12 - 16
        with open(output_filepath, 'wb') as f_out:
            bytes_read = 0
            while bytes_read < payload_size:
                read_len = min(CHUNK_SIZE, payload_size - bytes_read)
                ct_chunk = f_in.read(read_len)
                if not ct_chunk: break

                pt_chunk = decryptor.update(ct_chunk)
                f_out.write(pt_chunk)
                bytes_read += len(ct_chunk)
            tag = f_in.read(16)
            decryptor.finalize_with_tag(tag) 
