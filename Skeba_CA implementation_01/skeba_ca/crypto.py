"""Concrete primitives; LightSaber is never replaced by a simulated KEM."""
import hashlib
import hmac
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PK_LEN, SK_LEN, CT_LEN, KEY_LEN = 672, 1568, 736, 32
PROFILE = "SKEBA-CA-demo-v1"

def exact(value, length):
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(f"Expected {length} bytes")
    return value

class LightSaber:
    name = "LightSaber (official round-3 reference C)"

    def __init__(self, executable=None):
        self.executable = Path(executable) if executable else ROOT / "native" / (
            "lightsaber.exe" if os.name == "nt" else "lightsaber")
        if not self.executable.is_file():
            raise RuntimeError("LightSaber helper missing. Run: python build_native.py")

    def _run(self, operation, data, output_length):
        result = subprocess.run([str(self.executable), operation], input=data,
                                capture_output=True, timeout=15,
                                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        if result.returncode or len(result.stdout) != output_length:
            raise RuntimeError("LightSaber helper failed; no simulated fallback is available")
        return result.stdout

    def keypair(self):
        result = self._run("keypair", b"", PK_LEN + SK_LEN)
        return result[:PK_LEN], result[PK_LEN:]

    def encaps(self, pk):
        result = self._run("encaps", exact(pk, PK_LEN), CT_LEN + KEY_LEN)
        return result[:CT_LEN], result[CT_LEN:]

    def decaps(self, sk, ct):
        return self._run("decaps", exact(sk, SK_LEN) + exact(ct, CT_LEN), KEY_LEN)

def mac(key, message):
    return hmac.digest(key, message, "sha256")

def hkdf(ikm, info, salt=bytes(32), length=32):
    """RFC 5869 HKDF-SHA256, explicit all-zero default salt."""
    if not 1 <= length <= 255 * 32:
        raise ValueError("Invalid HKDF length")
    prk = mac(salt, ikm)
    output, block = b"", b""
    for counter in range(1, (length + 31) // 32 + 1):
        block = mac(prk, block + info + bytes([counter]))
        output += block
    return output[:length]

def password_mask(password, salt, pid, pk):
    if not isinstance(password, str):
        raise ValueError("Password must be text")
    base = hashlib.scrypt(password.encode("utf-8"), salt=exact(salt, 16),
                          n=32768, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return hkdf(base, b"card-mask-v1" + exact(pid, 16) + hashlib.sha256(exact(pk, PK_LEN)).digest())

def xor32(a, b):
    return bytes(x ^ y for x, y in zip(exact(a, 32), exact(b, 32)))

def context(pid, nu, ns, ct):
    # Fixed lengths make concatenation unambiguous: 16+32+32+736 = 816 bytes.
    return exact(pid, 16) + exact(nu, 32) + exact(ns, 32) + exact(ct, CT_LEN)

def auth_key(k, xi, ctx):
    return hkdf(exact(k, 32) + exact(xi, 32), b"client-auth" + ctx)

def client_tag(kauth, ctx):
    return mac(kauth, b"USER" + ctx)

def server_tag(kauth, ctx, au):
    return mac(kauth, b"SERVER" + ctx + exact(au, 32))

def session_key(kauth, ctx, au, server_proof):
    return hkdf(kauth, b"SESSION" + ctx + exact(au, 32) + exact(server_proof, 32))

def fingerprint(key):
    # Demonstration comparison only, never an authentication decision.
    return hashlib.sha256(key).hexdigest()[:24]
