import os
import sqlite3
from contextlib import closing

from blake3 import blake3
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="ANK Server")

DB_PATH = os.environ.get("ANK_DB", "ank.db")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (user_id TEXT PRIMARY KEY)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """)
    conn.commit()
    return conn


def user_id(public_key_b64: str) -> str:
    return blake3(public_key_b64.encode()).hexdigest()


class User(BaseModel):
    public_key: str


class Message(BaseModel):
    sender_id: str
    recipient_id: str
    ciphertext: str


@app.post("/users", status_code=201)
def create_user(user: User) -> dict:
    uid = user_id(user.public_key)
    with closing(connect()) as conn:
        try:
            conn.execute("INSERT INTO users (user_id) VALUES (?)", (uid,))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="user already exists")
        conn.commit()
    return {"status": "created", "user_id": uid}


@app.get("/users/{uid}")
def get_user(uid: str) -> dict:
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT user_id FROM users WHERE user_id = ?", (uid,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="unknown user")
    return {"user_id": row[0]}


@app.post("/messages", status_code=201)
def post_message(message: Message) -> dict:
    with closing(connect()) as conn:
        for uid in (message.sender_id, message.recipient_id):
            if (
                conn.execute("SELECT 1 FROM users WHERE user_id = ?", (uid,)).fetchone()
                is None
            ):
                raise HTTPException(status_code=404, detail=f"unknown user: {uid}")
        conn.execute(
            "INSERT INTO messages (sender_id, recipient_id, ciphertext) VALUES (?, ?, ?)",
            (message.sender_id, message.recipient_id, message.ciphertext),
        )
        conn.commit()
    return {"status": "stored"}


@app.get("/messages/{uid}")
def get_messages(uid: str) -> list[dict]:
    with closing(connect()) as conn:
        rows = conn.execute(
            "SELECT sender_id, ciphertext, created_at FROM messages WHERE recipient_id = ? ORDER BY id",
            (uid,),
        ).fetchall()
    return [
        {"sender_id": row[0], "ciphertext": row[1], "created_at": row[2]} for row in rows
    ]