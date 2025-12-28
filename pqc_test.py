import oqs
import time

with oqs.KeyEncapsulation("ML-KEM-768") as kem:
    start = time.time()
    public_key = kem.generate_keypair()
    keygen_time = time.time() - start

    start = time.time()
    ciphertext, shared_secret_enc = kem.encap_secret(public_key)
    encap_time = time.time() - start

    start = time.time()
    shared_secret_dec = kem.decap_secret(ciphertext)
    decap_time = time.time() - start

print("KeyGen Time:", keygen_time)
print("Encap Time:", encap_time)
print("Decap Time:", decap_time)
print("Shared secret match:", shared_secret_enc == shared_secret_dec)
