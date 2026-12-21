import base64
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ["ANK_DB"] = tempfile.mktemp(suffix=".db")

from fastapi.testclient import TestClient

path = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("ank_server_main", path)
main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main)

client = TestClient(main.app)


def pk(name: str) -> str:
    return base64.b64encode(name.encode()).decode()


def test_user_lifecycle():
    response = client.post("/users", json={"public_key": pk("alice")})
    assert response.status_code == 201
    uid = response.json()["user_id"]
    response = client.post("/users", json={"public_key": pk("alice")})
    assert response.status_code == 409
    response = client.get(f"/users/{uid}")
    assert response.status_code == 200


def test_message_flow():
    carol = client.post("/users", json={"public_key": pk("carol")}).json()["user_id"]
    response = client.post(
        "/messages",
        json={
            "sender_id": pk("dave"),
            "recipient_id": carol,
            "ciphertext": "xyz",
        },
    )
    assert response.status_code == 404
    dave = client.post("/users", json={"public_key": pk("dave")}).json()["user_id"]
    response = client.post(
        "/messages",
        json={
            "sender_id": dave,
            "recipient_id": carol,
            "ciphertext": "xyz",
        },
    )
    assert response.status_code == 201
    response = client.get(f"/messages/{carol}")
    assert response.status_code == 200
    assert response.json()[0]["ciphertext"] == "xyz"
    assert pk("dave") not in str(response.json())
    assert "dave@example.com" not in str(response.json())