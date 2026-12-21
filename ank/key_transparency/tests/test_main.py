import importlib.util
from pathlib import Path

from blake3 import blake3
from fastapi.testclient import TestClient

path = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("ank_kt_main", path)
main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main)

client = TestClient(main.app)


def test_register_and_lookup():
    email = "alice@example.com"
    digest = blake3(email.encode()).hexdigest()
    response = client.post("/keys", json={"email": email, "public_key": "abc123"})
    assert response.status_code == 200
    assert response.json()["email_hash"] == digest
    response = client.get(f"/keys/{digest}")
    assert response.status_code == 200
    assert response.json()["public_key"] == "abc123"


def test_unknown_key():
    response = client.get("/keys/" + "0" * 64)
    assert response.status_code == 404
