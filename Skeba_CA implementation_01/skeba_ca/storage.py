"""Local trusted registration ceremony and server-only SQLite storage."""
import json
import os
from pathlib import Path
import secrets
import sqlite3
from contextlib import contextmanager
from .crypto import PROFILE, password_mask, xor32

def private_create(path, text=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        if text is not None:
            handle.write(text)

class Store:
    def __init__(self, path):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise ValueError("Server database missing; run init first")

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @classmethod
    def create(cls, path, kem):
        pk, sk = kem.keypair()
        private_create(path)
        store = cls(path)
        with store.connect() as db:
            db.executescript("""
                CREATE TABLE config (id INTEGER PRIMARY KEY CHECK(id=1),
                    profile TEXT NOT NULL, pk BLOB NOT NULL, sk BLOB NOT NULL);
                CREATE TABLE users (pid BLOB PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                    xi BLOB NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)));
            """)
            db.execute("INSERT INTO config VALUES (1,?,?,?)", (PROFILE, pk, sk))
        return store

    def keys(self):
        with self.connect() as db:
            row = db.execute("SELECT profile,pk,sk FROM config WHERE id=1").fetchone()
        if not row or row[0] != PROFILE:
            raise ValueError("Unsupported database profile")
        return row[1], row[2]

    def active_secret(self, pid):
        with self.connect() as db:
            row = db.execute("SELECT xi FROM users WHERE pid=? AND active=1", (pid,)).fetchone()
        return row[0] if row else None

    def register(self, name, password, card_path):
        if not isinstance(name, str) or not 1 <= len(name) <= 100:
            raise ValueError("Name must contain 1-100 characters")
        if len(password) < 8:
            raise ValueError("Use at least 8 password characters for the demonstration")
        if Path(card_path).exists():
            raise ValueError("Card path already exists; choose a new filename")
        pid, xi, salt = secrets.token_bytes(16), secrets.token_bytes(32), secrets.token_bytes(16)
        pk, _ = self.keys()
        wrapped = xor32(xi, password_mask(password, salt, pid, pk))
        card = {"profile": PROFILE, "pid": pid.hex(), "salt": salt.hex(),
                "wrapped_xi": wrapped.hex(), "pk": pk.hex()}
        # This local command represents a trusted administrator's provisioning ceremony.
        # No x_i is sent on the public login network.
        with self.connect() as db:
            db.execute("INSERT INTO users VALUES (?,?,?,1)", (pid, name, xi))
            private_create(card_path, json.dumps(card, indent=2) + "\n")
        return card

    def set_active(self, name, active):
        with self.connect() as db:
            if db.execute("UPDATE users SET active=? WHERE name=?", (int(active), name)).rowcount != 1:
                raise ValueError("User not found")

def load_card(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))
