from blake3 import blake3
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="ANK Key Transparency")

_keys: dict[str, str] = {}


class KeyRegistration(BaseModel):
    email: str
    public_key: str


def email_hash(email: str) -> str:
    return blake3(email.strip().lower().encode()).hexdigest()


@app.post("/keys")
def register_key(registration: KeyRegistration) -> dict:
    digest = email_hash(registration.email)
    _keys[digest] = registration.public_key
    return {"status": "registered", "email_hash": digest}


@app.get("/keys/{digest}")
def get_key(digest: str) -> dict:
    public_key = _keys.get(digest)
    if public_key is None:
        raise HTTPException(status_code=404, detail="unknown key")
    return {"email_hash": digest, "public_key": public_key}
