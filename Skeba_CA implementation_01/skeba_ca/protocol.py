"""The four-message SKEBA-CA state machines and strict wire validation."""
import hmac
import re
import secrets
import time
from .crypto import (CT_LEN, PROFILE, auth_key, client_tag, context,
                     password_mask, server_tag, session_key, xor32)

class Rejected(Exception):
    """Expected protocol rejection; the network sends one generic error."""

def fields(message, kind, names):
    if not isinstance(message, dict) or set(message) != {"type", *names} or message.get("type") != kind:
        raise Rejected("Malformed message")

def unhex(text, size):
    if not isinstance(text, str) or len(text) != 2 * size or not re.fullmatch("[0-9a-f]+", text):
        raise Rejected("Invalid encoding or length")
    return bytes.fromhex(text)

class ClientExchange:
    def __init__(self, card, password, kem):
        if card.get("profile") != PROFILE:
            raise Rejected("Unsupported card profile")
        self.pid = unhex(card.get("pid"), 16)
        self.pk = unhex(card.get("pk"), 672)
        salt, wrapped = unhex(card.get("salt"), 16), unhex(card.get("wrapped_xi"), 32)
        # No offline password verifier. A wrong password is detected at server proof verification.
        self.xi = xor32(wrapped, password_mask(password, salt, self.pid, self.pk))
        self.kem, self.nu = kem, secrets.token_bytes(32)
        self.state, self.key = "NEW", None

    def start(self):
        if self.state != "NEW":
            raise Rejected("Client exchange already started")
        self.state = "WAIT_M2"
        return {"type": "M1", "pid": self.pid.hex(), "nu": self.nu.hex()}

    def answer(self, message):
        if self.state != "WAIT_M2":
            raise Rejected("Unexpected challenge")
        self.state = "FAILED"
        fields(message, "M2", ["ns"])
        ns = unhex(message["ns"], 32)
        ct, k = self.kem.encaps(self.pk)
        self.ctx = context(self.pid, self.nu, ns, ct)
        self.kauth = auth_key(k, self.xi, self.ctx)
        self.xi = None  # Drop reference; Python does not guarantee memory erasure.
        self.au = client_tag(self.kauth, self.ctx)
        self.state = "WAIT_M4"
        return {"type": "M3", "ct": ct.hex(), "au": self.au.hex()}

    def finish(self, message):
        if self.state != "WAIT_M4":
            raise Rejected("Unexpected server proof")
        self.state = "FAILED"
        fields(message, "M4", ["as"])
        proof = unhex(message["as"], 32)
        if not hmac.compare_digest(proof, server_tag(self.kauth, self.ctx, self.au)):
            raise Rejected("Server proof failed")
        self.key = session_key(self.kauth, self.ctx, self.au, proof)
        self.kauth = None
        self.state = "ACCEPTED"
        return self.key

class ServerExchange:
    def __init__(self, store, kem, ttl=30.0, clock=time.monotonic):
        self.store, self.kem, self.ttl, self.clock = store, kem, ttl, clock
        self.state, self.key = "NEW", None

    def challenge(self, message):
        if self.state != "NEW":
            raise Rejected("Exchange already started")
        self.state = "FAILED"
        fields(message, "M1", ["pid", "nu"])
        self.pid, self.nu = unhex(message["pid"], 16), unhex(message["nu"], 32)
        if self.store.active_secret(self.pid) is None:
            raise Rejected("Unknown or inactive account")
        self.ns = secrets.token_bytes(32)
        self.deadline = self.clock() + self.ttl
        self.state = "WAIT_M3"
        return {"type": "M2", "ns": self.ns.hex()}

    def finish(self, message):
        if self.state != "WAIT_M3":
            raise Rejected("Challenge missing or already consumed")
        # One proof attempt per connection, including failure. This prevents reuse.
        self.state = "FAILED"
        if self.clock() >= self.deadline:
            raise Rejected("Expired challenge")
        fields(message, "M3", ["ct", "au"])
        ct, au = unhex(message["ct"], CT_LEN), unhex(message["au"], 32)
        xi = self.store.active_secret(self.pid)
        if xi is None:
            raise Rejected("Account no longer active")
        _, sk = self.store.keys()
        k = self.kem.decaps(sk, ct)
        ctx = context(self.pid, self.nu, self.ns, ct)
        kauth = auth_key(k, xi, ctx)
        if not hmac.compare_digest(au, client_tag(kauth, ctx)):
            raise Rejected("Client proof failed")
        if self.clock() >= self.deadline:
            raise Rejected("Expired during verification")
        proof = server_tag(kauth, ctx, au)
        self.key = session_key(kauth, ctx, au, proof)
        self.state = "ACCEPTED"
        return {"type": "M4", "as": proof.hex()}
