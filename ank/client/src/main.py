import base64
import json
from pathlib import Path

import httpx
import typer
from blake3 import blake3
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox

app = typer.Typer(help="ANK client")
ANK_DIR = Path.home() / ".ank"
CONFIG_PATH = ANK_DIR / "config.json"
KEYS_PATH = ANK_DIR / "keys.json"


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        typer.echo("not registered, run: ank register", err=True)
        raise typer.Exit(code=1)
    return json.loads(CONFIG_PATH.read_text())


def load_private_key() -> PrivateKey:
    if not KEYS_PATH.exists():
        typer.echo("no keys found, run: ank register", err=True)
        raise typer.Exit(code=1)
    data = json.loads(KEYS_PATH.read_text())
    return PrivateKey(base64.b64decode(data["private_key"]))


def public_key_b64() -> str:
    data = json.loads(KEYS_PATH.read_text())
    return data["public_key"]


def email_hash(email: str) -> str:
    return blake3(email.strip().lower().encode()).hexdigest()


def user_id(public_key_b64: str) -> str:
    return blake3(public_key_b64.encode()).hexdigest()


def encrypt_to(public_key_b64: str, plaintext: str) -> str:
    box = SealedBox(PublicKey(base64.b64decode(public_key_b64)))
    return base64.b64encode(box.encrypt(plaintext.encode())).decode()


def decrypt(private_key: PrivateKey, ciphertext_b64: str) -> str:
    box = SealedBox(private_key)
    return box.decrypt(base64.b64decode(ciphertext_b64)).decode()


@app.command()
def register(
    email: str, server: str = "http://localhost:8000", kt: str = "http://localhost:8001"
) -> None:
    private = PrivateKey.generate()
    public = private.public_key
    ANK_DIR.mkdir(parents=True, exist_ok=True)
    KEYS_PATH.write_text(
        json.dumps(
            {
                "private_key": base64.b64encode(bytes(private)).decode(),
                "public_key": base64.b64encode(bytes(public)).decode(),
            }
        )
    )
    CONFIG_PATH.write_text(json.dumps({"email": email, "server": server, "kt": kt}))
    with httpx.Client() as client:
        response = client.post(f"{server}/users", json={"public_key": public_key_b64()})
        response.raise_for_status()
        response = client.post(
            f"{kt}/keys", json={"email": email, "public_key": public_key_b64()}
        )
        response.raise_for_status()
    typer.echo(f"registered {email}")


@app.command()
def send(
    to: str = typer.Option(..., help="recipient email"),
    message: str = typer.Option(..., help="plain text message"),
) -> None:
    config = load_config()
    with httpx.Client() as client:
        response = client.get(f"{config['kt']}/keys/{email_hash(to)}")
        if response.status_code == 404:
            typer.echo(f"no public key for {to}", err=True)
            raise typer.Exit(code=1)
        response.raise_for_status()
        recipient_key = response.json()["public_key"]
        ciphertext = encrypt_to(recipient_key, message)
        response = client.post(
            f"{config['server']}/messages",
            json={
                "sender_id": user_id(public_key_b64()),
                "recipient_id": user_id(recipient_key),
                "ciphertext": ciphertext,
            },
        )
        response.raise_for_status()
    typer.echo("sent")


@app.command()
def read() -> None:
    config = load_config()
    private = load_private_key()
    with httpx.Client() as client:
        response = client.get(f"{config['server']}/messages/{user_id(public_key_b64())}")
        response.raise_for_status()
        messages = response.json()
    if not messages:
        typer.echo("no messages")
        return
    for message in messages:
        try:
            body = decrypt(private, message["ciphertext"])
        except CryptoError:
            body = "<undecryptable>"
        typer.echo(f"[{message['created_at']}] {message['sender_id'][:8]}: {body}")


@app.command()
def whoami() -> None:
    config = load_config()
    typer.echo(config["email"])


if __name__ == "__main__":
    app()
