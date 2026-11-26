"""Supervisor demonstration: real TCP exchange plus controlled adversarial inputs."""
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import secrets
import socket
import tempfile
import time
from .crypto import (PROFILE, auth_key, client_tag, context, fingerprint, hkdf)
from .network import Server, login, receive, send
from .protocol import Rejected
from .storage import Store

PASSWORD = "Supervisor-demo-only-2026!"

def flip(text):
    data = bytearray.fromhex(text)
    data[0] ^= 1
    return data.hex()

def run_demo(kem, step=False, report=None):
    cases, transcript, events = [], {}, []
    print("\nSKEBA-CA | Registration -> Login -> Mutual authentication -> Session key")
    print("Real LightSaber C + scrypt + HKDF-SHA256 + HMAC-SHA256")
    print("Two independent endpoints communicate over loopback TCP. No key is sent over TCP.\n")

    def pause(text):
        print("\n" + text)
        if step:
            input("Press Enter to run this experiment... ")

    def record(name, ok, explanation):
        cases.append({"name": name, "passed": bool(ok), "explanation": explanation})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {explanation}")

    def rejected(name, action, explanation):
        try:
            action()
        except Rejected:
            record(name, True, explanation)
        else:
            record(name, False, "Unexpected acceptance")

    def trace(label, message):
        transcript[label] = copy.deepcopy(message)
        descriptions = {
            "M1": "Client -> server: pseudonym (16 bytes) + fresh client nonce (32 bytes)",
            "M2": "Server -> client: fresh one-time challenge (32 bytes)",
            "M3": "Client -> server: LightSaber ciphertext (736 bytes) + client HMAC (32 bytes)",
            "M4": "Server -> client: server HMAC (32 bytes); client verifies before accepting",
        }
        print(f"  {label}  {descriptions[label]}")

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="skeba-supervisor-") as temp:
        base = Path(temp)
        pause("1. REGISTRATION: trusted administrator provisions an account and a simulated smart card.")
        store = Store.create(base / "server.db", kem)
        card = store.register("doctor", PASSWORD, base / "doctor-card.json")
        print("  Server: stores PID, random 256-bit x_i, account status and its own Saber private key.")
        print("  Card: stores PID, salt, password-masked x_i and the authentic server public key.")
        print("  Password stays local. The card file is a software model, not physical smart-card hardware.")
        record("registration", True, "Provisioned independent server and card records")

        def emit(event, **details):
            events.append({"event": event, **details})

        with Server(("127.0.0.1", 0), store, kem, emit=emit) as service:
            service.start_background()
            address = service.server_address
            try:
                pause("2. HONEST LOGIN: correct password and registered card.")
                key = login(address, card, PASSWORD, kem, trace=trace)
                # The handler sends M4 before publishing the local diagnostic event.
                # Wait on the short scheduling race, not on protocol acceptance.
                deadline = time.monotonic() + 2
                while not any(e["event"] == "server_accepted" for e in events) and time.monotonic() < deadline:
                    time.sleep(0.01)
                server_fp = next((e["key_fingerprint"] for e in events if e["event"] == "server_accepted"), None)
                client_fp = fingerprint(key)
                print(f"  Client session-key fingerprint: {client_fp}")
                print(f"  Server session-key fingerprint: {server_fp}")
                record("mutual_authentication", client_fp == server_fp,
                       "Both independently derived the same key fingerprint; raw keys were not logged")

                pause("3. WRONG PASSWORD: recovering the wrong x_i produces an invalid client proof.")
                rejected("wrong_password", lambda: login(address, card, "Incorrect-password!", kem),
                         "Server rejected the client; no authenticated session was established")

                pause("4. RESEARCH CONTROL: anyone can encapsulate to a public key.")
                pk, sk = store.keys()
                ct, attacker_k = kem.encaps(pk)
                record("kem_only_control", kem.decaps(sk, ct) == attacker_k,
                       "Attacker and server can share K. This is not evidence of registered identity")
                print("  This deliberately unauthenticated control is not a complete reimplementation of original SKEBA.")

                def public_attacker(kem_only=False):
                    # Attacker receives only PUBLIC PID and pk; no card secret or password is used.
                    pid, nu = bytes.fromhex(card["pid"]), secrets.token_bytes(32)
                    with socket.create_connection(address, timeout=5) as sock, sock.makefile("rwb") as stream:
                        send(stream, {"type": "M1", "pid": pid.hex(), "nu": nu.hex()})
                        m2 = receive(stream)
                        attack_ct, attack_k = kem.encaps(pk)
                        ctx = context(pid, nu, bytes.fromhex(m2["ns"]), attack_ct)
                        ka = hkdf(attack_k, b"client-auth" + ctx) if kem_only else auth_key(attack_k, secrets.token_bytes(32), ctx)
                        send(stream, {"type": "M3", "ct": attack_ct.hex(), "au": client_tag(ka, ctx).hex()})
                        return receive(stream)

                pause("5. CLIENT IMPERSONATION: attacker knows the account pseudonym, public key and its own K.")
                rejected("public_key_impersonation", public_attacker,
                         "A proof using a guessed x_i was rejected")
                rejected("hmac_using_k_only", lambda: public_attacker(kem_only=True),
                         "A proof derived only from the attacker-known K was rejected")

                pause("6. TAMPERING: change a ciphertext byte or a client authentication-tag byte.")
                rejected("modified_ciphertext", lambda: login(address, card, PASSWORD, kem,
                         tamper=lambda m: dict(m, ct=flip(m["ct"]))), "Modified ciphertext was rejected")
                rejected("modified_client_tag", lambda: login(address, card, PASSWORD, kem,
                         tamper=lambda m: dict(m, au=flip(m["au"]))), "Modified client HMAC was rejected")

                pause("7. REPLAY: reuse the recorded M1 and M3 from the successful login.")
                def replay():
                    with socket.create_connection(address, timeout=5) as sock, sock.makefile("rwb") as stream:
                        send(stream, transcript["M1"])
                        receive(stream)  # New N_S makes the old proof invalid.
                        send(stream, transcript["M3"])
                        return receive(stream)
                rejected("transcript_replay", replay, "Fresh server challenge invalidated the old proof")

                pause("8. SERVER AUTHENTICATION: alter M4 after reception, before client verification.")
                rejected("modified_server_proof", lambda: login(address, card, PASSWORD, kem,
                         response_tamper=lambda m: dict(m, **{"as": flip(m["as"])})),
                         "Client rejected the server proof and did not release its session key")
                print("  The server already verified the legitimate client; it cannot know M4 was delivered intact.")

                pause("9. ACCOUNT CONTROL: disable the account and attempt login again.")
                store.set_active("doctor", False)
                rejected("disabled_account", lambda: login(address, card, PASSWORD, kem),
                         "Disabled account was rejected before encapsulation")
            finally:
                service.shutdown()

    success = all(c["passed"] for c in cases) and not any(e["event"] == "server_internal_error" for e in events)
    result = {"profile": PROFILE, "created_utc": datetime.now(timezone.utc).isoformat(),
              "python": platform.python_version(), "platform": platform.platform(),
              "native_sha256": hashlib.sha256(kem.executable.read_bytes()).hexdigest(),
              "passed": success, "elapsed_seconds_including_pauses": round(time.perf_counter() - started, 3),
              "cases": cases, "honest_public_transcript": transcript,
              "client_key_fingerprint": client_fp, "server_key_fingerprint": server_fp,
              "server_events": events,
              "scope": "Executable evidence for tested scenarios; not a general security or post-quantum proof"}
    if report:
        report = Path(report)
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"\nEvidence report: {report.resolve()}")
    print(f"\nResult: {sum(c['passed'] for c in cases)}/{len(cases)} demonstrations passed.")
    print("Claim: the registered-secret proof blocked the tested public-key impersonation attempts.")
    print("Scope: research prototype; tests do not constitute a complete cryptographic security proof.")
    return success
