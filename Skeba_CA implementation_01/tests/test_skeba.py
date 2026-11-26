import concurrent.futures
import copy
import hashlib
import io
import json
from pathlib import Path
import secrets
import socket
import tempfile
import unittest

from skeba_ca.crypto import (LightSaber, auth_key, client_tag, context, hkdf, mac)
from skeba_ca.network import Server, login, receive, send
from skeba_ca.protocol import ClientExchange, Rejected, ServerExchange
from skeba_ca.storage import Store

PASSWORD = "Research-demo-only-2026!"

def flip(text):
    data = bytearray.fromhex(text)
    data[0] ^= 1
    return data.hex()

class PrimitiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kem = LightSaber()

    def test_hkdf_rfc5869_case_1(self):
        out = hkdf(bytes.fromhex("0b" * 22), bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
                   bytes.fromhex("000102030405060708090a0b0c"), 42)
        self.assertEqual(out.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_hmac_rfc4231_case_1(self):
        self.assertEqual(mac(bytes.fromhex("0b" * 20), b"Hi There").hex(),
                         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    def test_all_100_official_lightsaber_decapsulation_vectors(self):
        path = Path(__file__).with_name("lightsaber-kat.rsp")
        vectors, vector = [], {}
        for line in path.read_text().splitlines():
            if " = " in line:
                k, v = line.split(" = ", 1)
                if k == "count" and vector:
                    vectors.append(vector)
                    vector = {}
                vector[k] = v
        if vector:
            vectors.append(vector)
        self.assertEqual(len(vectors), 100)
        for vector in vectors:
            with self.subTest(count=vector["count"]):
                actual = self.kem.decaps(bytes.fromhex(vector["sk"]), bytes.fromhex(vector["ct"]))
                self.assertEqual(actual, bytes.fromhex(vector["ss"]))

    def test_real_kem_roundtrips_and_randomness(self):
        pk, sk = self.kem.keypair()
        seen = set()
        for _ in range(12):
            ct, secret = self.kem.encaps(pk)
            self.assertEqual(self.kem.decaps(sk, ct), secret)
            self.assertNotIn(ct, seen)
            seen.add(ct)

    def test_modified_ciphertext_returns_fallback_key(self):
        pk, sk = self.kem.keypair()
        ct, secret = self.kem.encaps(pk)
        mutated = bytes.fromhex(flip(ct.hex()))
        self.assertNotEqual(self.kem.decaps(sk, mutated), secret)
        self.assertEqual(self.kem.decaps(sk, mutated), self.kem.decaps(sk, mutated))

    def test_malformed_kem_input_rejected_before_native_call(self):
        with self.assertRaises(ValueError):
            self.kem.encaps(bytes(671))
        with self.assertRaises(ValueError):
            self.kem.decaps(bytes(1568), bytes(735))

class ProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="skeba-tests-")
        cls.base = Path(cls.temp.name)
        cls.kem = LightSaber()
        cls.store = Store.create(cls.base / "server.db", cls.kem)
        cls.card = cls.store.register("doctor", PASSWORD, cls.base / "card.json")
        cls.card2 = cls.store.register("nurse", PASSWORD, cls.base / "card2.json")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.store.set_active("doctor", True)

    def exchange(self, password=PASSWORD, clock=None):
        client = ClientExchange(self.card, password, self.kem)
        server = ServerExchange(self.store, self.kem, **({"clock": clock} if clock else {}))
        m1 = client.start()
        m2 = server.challenge(m1)
        m3 = client.answer(m2)
        return client, server, m1, m2, m3

    def test_registration_does_not_store_plaintext_password_or_xi_on_card(self):
        card_text = json.dumps(self.card)
        xi = self.store.active_secret(bytes.fromhex(self.card["pid"]))
        self.assertNotIn(PASSWORD, card_text)
        self.assertNotIn(xi.hex(), card_text)
        self.assertNotIn(PASSWORD.encode(), (self.base / "server.db").read_bytes())

    def test_duplicate_registration_and_card_overwrite_rejected(self):
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.register("doctor", PASSWORD, self.base / "duplicate.json")
        self.assertFalse((self.base / "duplicate.json").exists())
        with self.assertRaises(ValueError):
            self.store.register("other", PASSWORD, self.base / "card.json")

    def test_honest_mutual_authentication_exact_key_equality(self):
        client, server, _, _, m3 = self.exchange()
        self.assertIsNone(client.key)
        m4 = server.finish(m3)
        self.assertEqual(client.finish(m4), server.key)
        self.assertEqual(client.state, "ACCEPTED")
        self.assertEqual(server.state, "ACCEPTED")
        self.assertEqual(len(client.key), 32)

    def test_wrong_password_rejected_no_server_key(self):
        _, server, _, _, m3 = self.exchange("Incorrect-password!")
        with self.assertRaises(Rejected):
            server.finish(m3)
        self.assertIsNone(server.key)

    def test_known_identity_public_encapsulation_does_not_authenticate(self):
        server = ServerExchange(self.store, self.kem)
        pid, nu = bytes.fromhex(self.card["pid"]), secrets.token_bytes(32)
        m2 = server.challenge({"type": "M1", "pid": pid.hex(), "nu": nu.hex()})
        ct, attacker_k = self.kem.encaps(bytes.fromhex(self.card["pk"]))
        ctx = context(pid, nu, bytes.fromhex(m2["ns"]), ct)
        fake = client_tag(auth_key(attacker_k, secrets.token_bytes(32), ctx), ctx)
        with self.assertRaises(Rejected):
            server.finish({"type": "M3", "ct": ct.hex(), "au": fake.hex()})
        self.assertIsNone(server.key)

    def test_kem_only_hmac_is_not_sufficient(self):
        server = ServerExchange(self.store, self.kem)
        pid, nu = bytes.fromhex(self.card["pid"]), secrets.token_bytes(32)
        m2 = server.challenge({"type": "M1", "pid": pid.hex(), "nu": nu.hex()})
        pk, sk = self.store.keys()
        ct, attacker_k = self.kem.encaps(pk)
        self.assertEqual(attacker_k, self.kem.decaps(sk, ct))  # KEM-only control succeeds.
        ctx = context(pid, nu, bytes.fromhex(m2["ns"]), ct)
        fake = client_tag(hkdf(attacker_k, b"client-auth" + ctx), ctx)
        with self.assertRaises(Rejected):
            server.finish({"type": "M3", "ct": ct.hex(), "au": fake.hex()})

    def test_ciphertext_tampering_rejected(self):
        _, server, _, _, m3 = self.exchange()
        m3["ct"] = flip(m3["ct"])
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_client_tag_tampering_rejected(self):
        _, server, _, _, m3 = self.exchange()
        m3["au"] = flip(m3["au"])
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_server_tag_tampering_rejected_no_client_key(self):
        client, server, _, _, m3 = self.exchange()
        m4 = server.finish(m3)
        m4["as"] = flip(m4["as"])
        with self.assertRaises(Rejected):
            client.finish(m4)
        self.assertIsNone(client.key)

    def test_reflection_of_user_tag_as_server_tag_rejected(self):
        client, _, _, _, m3 = self.exchange()
        with self.assertRaises(Rejected):
            client.finish({"type": "M4", "as": m3["au"]})

    def test_replay_after_acceptance_rejected(self):
        _, server, _, _, m3 = self.exchange()
        server.finish(m3)
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_retry_after_failed_proof_rejected(self):
        _, server, _, _, m3 = self.exchange()
        bad = dict(m3, au=flip(m3["au"]))
        with self.assertRaises(Rejected):
            server.finish(bad)
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_old_transcript_with_new_challenge_rejected(self):
        _, original, m1, m2, m3 = self.exchange()
        original.finish(m3)
        second = ServerExchange(self.store, self.kem)
        new_m2 = second.challenge(m1)
        self.assertNotEqual(m2, new_m2)
        with self.assertRaises(Rejected):
            second.finish(m3)

    def test_cross_session_proof_swap_rejected(self):
        _, server1, _, _, m3a = self.exchange()
        _, server2, _, _, m3b = self.exchange()
        with self.assertRaises(Rejected):
            server1.finish(m3b)
        with self.assertRaises(Rejected):
            server2.finish(m3a)

    def test_cross_user_identity_substitution_rejected(self):
        client = ClientExchange(self.card, PASSWORD, self.kem)
        m1 = client.start()
        m1["pid"] = self.card2["pid"]
        server = ServerExchange(self.store, self.kem)
        m3 = client.answer(server.challenge(m1))
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_client_nonce_tampering_rejected(self):
        client = ClientExchange(self.card, PASSWORD, self.kem)
        m1 = client.start()
        m1["nu"] = flip(m1["nu"])
        server = ServerExchange(self.store, self.kem)
        m3 = client.answer(server.challenge(m1))
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_server_nonce_tampering_rejected(self):
        client = ClientExchange(self.card, PASSWORD, self.kem)
        server = ServerExchange(self.store, self.kem)
        m2 = server.challenge(client.start())
        m2["ns"] = flip(m2["ns"])
        with self.assertRaises(Rejected):
            server.finish(client.answer(m2))

    def test_expiry_rejected_without_sleep(self):
        now = [100.0]
        _, server, _, _, m3 = self.exchange(clock=lambda: now[0])
        now[0] += 30
        with self.assertRaises(Rejected):
            server.finish(m3)
        self.assertIsNone(server.key)

    def test_unknown_and_disabled_account_rejected(self):
        for pid in [secrets.token_bytes(16).hex(), self.card["pid"]]:
            self.store.set_active("doctor", False)
            with self.assertRaises(Rejected):
                ServerExchange(self.store, self.kem).challenge(
                    {"type": "M1", "pid": pid, "nu": secrets.token_hex(32)})

    def test_revocation_during_handshake_rejected(self):
        _, server, _, _, m3 = self.exchange()
        self.store.set_active("doctor", False)
        with self.assertRaises(Rejected):
            server.finish(m3)

    def test_fresh_sessions_have_distinct_keys(self):
        keys = []
        for _ in range(4):
            c, s, _, _, m3 = self.exchange()
            keys.append(c.finish(s.finish(m3)))
        self.assertEqual(len(set(keys)), 4)

    def test_lost_m4_does_not_make_client_accept(self):
        client, server, _, _, m3 = self.exchange()
        server.finish(m3)
        self.assertEqual(server.state, "ACCEPTED")
        self.assertEqual(client.state, "WAIT_M4")
        self.assertIsNone(client.key)

    def test_m4_replayed_to_different_client_rejected(self):
        _, first, _, _, m3 = self.exchange()
        old_m4 = first.finish(m3)
        second_client, _, _, _, _ = self.exchange()
        with self.assertRaises(Rejected):
            second_client.finish(old_m4)

    def test_out_of_order_and_malformed_messages_rejected(self):
        for bad in [{}, {"type": "M3"}, {"type": "M1", "pid": "00", "nu": "00"},
                    {"type": "M1", "pid": self.card["pid"], "nu": "00" * 32, "extra": 1}]:
            with self.assertRaises(Rejected):
                ServerExchange(self.store, self.kem).challenge(bad)
        with self.assertRaises(Rejected):
            ServerExchange(self.store, self.kem).finish({"type": "M3"})

    def test_network_honest_and_wrong_password(self):
        events = []
        with Server(("127.0.0.1", 0), self.store, self.kem,
                    emit=lambda event, **kw: events.append((event, kw))) as service:
            service.start_background()
            try:
                key = login(service.server_address, self.card, PASSWORD, self.kem)
                self.assertEqual(len(key), 32)
                with self.assertRaises(Rejected):
                    login(service.server_address, self.card, "Wrong-password!", self.kem)
            finally:
                service.shutdown()
        self.assertTrue(any(e[0] == "server_accepted" for e in events))
        self.assertFalse(any(e[0] == "server_internal_error" for e in events))

    def test_parallel_network_sessions(self):
        with Server(("127.0.0.1", 0), self.store, self.kem) as service:
            service.start_background()
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    futures = [pool.submit(login, service.server_address, self.card, PASSWORD, self.kem)
                               for _ in range(6)]
                    keys = [f.result() for f in futures]
                self.assertEqual(len(set(keys)), 6)
            finally:
                service.shutdown()

    def test_network_replay_and_parser_rejection(self):
        transcript = {}
        with Server(("127.0.0.1", 0), self.store, self.kem) as service:
            service.start_background()
            try:
                login(service.server_address, self.card, PASSWORD, self.kem,
                      trace=lambda label, msg: transcript.update({label: copy.deepcopy(msg)}))
                with socket.create_connection(service.server_address) as sock, sock.makefile("rwb") as f:
                    send(f, transcript["M1"])
                    receive(f)
                    send(f, transcript["M3"])
                    with self.assertRaises(Rejected):
                        receive(f)
                with socket.create_connection(service.server_address) as sock, sock.makefile("rwb") as f:
                    f.write(b'{"type":"M1","type":"M3"}\n')
                    f.flush()
                    with self.assertRaises(Rejected):
                        receive(f)
            finally:
                service.shutdown()

    def test_network_client_rejects_modified_m4(self):
        with Server(("127.0.0.1", 0), self.store, self.kem) as service:
            service.start_background()
            try:
                with self.assertRaises(Rejected):
                    login(service.server_address, self.card, PASSWORD, self.kem,
                          response_tamper=lambda m: dict(m, **{"as": flip(m["as"])}))
            finally:
                service.shutdown()

    def test_parser_rejects_duplicate_oversized_and_truncated_frames(self):
        for frame in [b'{"type":"M1","type":"M3"}\n', b"x" * 5000 + b"\n",
                      b'{"type":"M1"}', b"[]\n", b"null\n", b"\xff\n"]:
            with self.assertRaises(Rejected):
                receive(io.BytesIO(frame))

if __name__ == "__main__":
    unittest.main()
