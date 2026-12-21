import base64
import importlib.util
from pathlib import Path

from nacl.public import PrivateKey

path = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("ank_client_main", path)
main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main)


def test_encrypt_decrypt_roundtrip():
    private = PrivateKey.generate()
    public_b64 = base64.b64encode(bytes(private.public_key)).decode()
    ciphertext = main.encrypt_to(public_b64, "hello ank")
    assert main.decrypt(private, ciphertext) == "hello ank"


def test_user_id_is_key_derived_not_email():
    public_b64 = base64.b64encode(b"fake-public-key").decode()
    uid = main.user_id(public_b64)
    assert uid == main.user_id(public_b64)
    assert len(uid) == 64
    assert "alice" not in uid
