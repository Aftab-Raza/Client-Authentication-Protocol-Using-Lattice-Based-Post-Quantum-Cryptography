"""Actual TCP transport: exactly one four-message exchange per connection."""
import json
import socket
import socketserver
import threading
from .crypto import fingerprint
from .protocol import ClientExchange, Rejected, ServerExchange

MAX_LINE = 4096

def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise Rejected("Duplicate JSON key")
        out[key] = value
    return out

def send(stream, message):
    payload = json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    if len(payload) > MAX_LINE:
        raise Rejected("Message too long")
    stream.write(payload)
    stream.flush()

def receive(stream):
    data = stream.readline(MAX_LINE + 1)
    if not data or len(data) > MAX_LINE or not data.endswith(b"\n"):
        raise Rejected("Truncated or oversized message")
    try:
        result = json.loads(data.decode("ascii"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Rejected("Invalid JSON") from exc
    if not isinstance(result, dict) or result.get("type") == "ERROR":
        raise Rejected("Authentication rejected")
    return result

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(self.server.ttl)
        exchange = ServerExchange(self.server.store, self.server.kem, self.server.ttl)
        try:
            m1 = receive(self.rfile)
            m2 = exchange.challenge(m1)
            send(self.wfile, m2)
            self.server.emit("challenge_sent", pid=exchange.pid.hex())
            m3 = receive(self.rfile)
            m4 = exchange.finish(m3)
            send(self.wfile, m4)
            self.server.emit("server_accepted", pid=exchange.pid.hex(),
                             key_fingerprint=fingerprint(exchange.key))
        except (Rejected, OSError, ValueError) as exc:
            self.server.emit("server_rejected", reason=str(exc))
            try:
                send(self.wfile, {"type": "ERROR", "error": "authentication_failed"})
            except OSError:
                pass
        except Exception as exc:
            # Fail closed; expose no exception details to the peer.
            self.server.emit("server_internal_error", error_type=type(exc).__name__)
            try:
                send(self.wfile, {"type": "ERROR", "error": "authentication_failed"})
            except OSError:
                pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, store, kem, emit=None, ttl=30):
        self.store, self.kem, self.ttl = store, kem, ttl
        self.emit = emit or (lambda *a, **kw: None)
        super().__init__(address, Handler)

    def start_background(self):
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread

def login(address, card, password, kem, trace=None, tamper=None, response_tamper=None):
    trace = trace or (lambda *a: None)
    client = ClientExchange(card, password, kem)
    with socket.create_connection(address, timeout=35) as sock, sock.makefile("rwb") as stream:
        m1 = client.start()
        trace("M1", m1)
        send(stream, m1)
        m2 = receive(stream)
        trace("M2", m2)
        m3 = client.answer(m2)
        if tamper:
            m3 = tamper(m3)
        trace("M3", m3)
        send(stream, m3)
        m4 = receive(stream)
        if response_tamper:
            m4 = response_tamper(m4)
        trace("M4", m4)
        return client.finish(m4)
