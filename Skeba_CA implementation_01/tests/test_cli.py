"""Check the supervisor's persistent workflow in genuinely separate processes."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "Cli-test-password-2026!"

class SeparateProcessTests(unittest.TestCase):
    def test_init_registration_login_wrong_password_and_revocation(self):
        with tempfile.TemporaryDirectory(prefix="skeba-cli-") as temp:
            db, card = str(Path(temp) / "server.db"), str(Path(temp) / "card.json")
            def cli(args, passwords=""):
                # Only this test replaces terminal password input with an anonymous pipe.
                wrapper = "import sys,skeba;skeba.getpass.getpass=lambda prompt:sys.stdin.readline().rstrip('\\n');sys.exit(skeba.main())"
                return subprocess.run([sys.executable, "-c", wrapper, *args], input=passwords,
                                      capture_output=True, text=True, timeout=30, cwd=ROOT)
            result = cli(["init", "--db", db])
            self.assertEqual(result.returncode, 0, result.stderr)
            result = cli(["register", "--db", db, "--user", "doctor", "--card", card],
                         PASSWORD + "\n" + PASSWORD + "\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            with socket.socket() as port_probe:
                port_probe.bind(("127.0.0.1", 0))
                port = str(port_probe.getsockname()[1])
            log_path = Path(temp) / "server.log"
            with log_path.open("w", encoding="utf-8") as log:
                proc = subprocess.Popen([sys.executable, "skeba.py", "server", "--db", db, "--port", port],
                                        stdout=log, stderr=log, cwd=ROOT,
                                        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
                try:
                    for _ in range(100):
                        if "listening" in log_path.read_text(encoding="utf-8"):
                            break
                        self.assertIsNone(proc.poll(), "Server exited before startup")
                        time.sleep(0.05)
                    else:
                        self.fail("Server did not start")
                    result = cli(["login", "--card", card, "--port", port], PASSWORD + "\n")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("ACCEPTED", result.stdout)
                    fingerprint = result.stdout.split("Session-key fingerprint: ")[1].strip()
                    result = cli(["login", "--card", card, "--port", port], "Wrong-password!\n")
                    self.assertEqual(result.returncode, 1)
                    result = cli(["account", "--db", db, "--user", "doctor", "--status", "disabled"])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result = cli(["login", "--card", card, "--port", port], PASSWORD + "\n")
                    self.assertEqual(result.returncode, 1)
                finally:
                    proc.terminate()
                    proc.wait(timeout=10)
            text = log_path.read_text(encoding="utf-8")
            self.assertIn(fingerprint, text)
            self.assertNotIn(PASSWORD, text)
            self.assertNotIn("server_internal_error", text)
