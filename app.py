from fastapi import FastAPI
from pydantic import BaseModel
import oqs, base64, hashlib

app = FastAPI()
ALG = "ML-KEM-768"

# ---------- MODELS ----------
class EncapsulateRequest(BaseModel):
    public_key_b64: str

class DecapsulateRequest(BaseModel):
    ciphertext_b64: str
    secret_key_b64: str

# ---------- KEYGEN ----------
@app.get("/pqc/keygen")
def pqc_keygen():
    kem = oqs.KeyEncapsulation(ALG)
    public_key = kem.generate_keypair()
    secret_key = kem.export_secret_key()

    return {
        "algorithm": ALG,
        "public_key": base64.b64encode(public_key).decode(),
        "secret_key": base64.b64encode(secret_key).decode()
    }

# ---------- ENCAPSULATE ----------
@app.post("/pqc/encapsulate")
def pqc_encapsulate(req: EncapsulateRequest):
    kem = oqs.KeyEncapsulation(ALG)  # ✅ NO generate_keypair here

    ciphertext, shared_secret = kem.encap_secret(
        base64.b64decode(req.public_key_b64)
    )

    aes_key = hashlib.sha256(shared_secret).digest()[:32]

    return {
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "aes_session_key": base64.b64encode(aes_key).decode()
    }

# ---------- DECAPSULATE ----------
@app.post("/pqc/decapsulate")
def pqc_decapsulate(req: DecapsulateRequest):
    
    kem = oqs.KeyEncapsulation(ALG, secret_key=base64.b64decode(req.secret_key_b64))
    shared_secret = kem.decap_secret(
        base64.b64decode(req.ciphertext_b64)
    )

    aes_key = hashlib.sha256(shared_secret).digest()[:32]

    return {
        "aes_session_key": base64.b64encode(aes_key).decode()
    }

