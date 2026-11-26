"""SKEBA-CA: runnable user-server authentication research prototype."""
import argparse
from datetime import datetime, timezone
import getpass
import json
import sqlite3
import sys
from skeba_ca.crypto import LightSaber, fingerprint
from skeba_ca.demo import run_demo
from skeba_ca.network import Server, login
from skeba_ca.protocol import Rejected
from skeba_ca.storage import Store, load_card

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create new server keys and private account database")
    init.add_argument("--db", default="runtime/server.db")
    register = commands.add_parser("register", help="Trusted local registration, password entered privately")
    register.add_argument("--db", default="runtime/server.db")
    register.add_argument("--user", required=True)
    register.add_argument("--card", required=True)
    server = commands.add_parser("server", help="Run authentication server on loopback TCP")
    server.add_argument("--db", default="runtime/server.db")
    server.add_argument("--port", type=int, default=8765)
    server.add_argument("--ttl", type=float, default=30)
    client = commands.add_parser("login", help="Authenticate with card and locally entered password")
    client.add_argument("--card", required=True)
    client.add_argument("--port", type=int, default=8765)
    client.add_argument("--trace", action="store_true", help="Show public wire frames; never raw secrets")
    account = commands.add_parser("account", help="Local administrator enables/disables an account")
    account.add_argument("--db", default="runtime/server.db")
    account.add_argument("--user", required=True)
    account.add_argument("--status", choices=["active", "disabled"], required=True)
    demo = commands.add_parser("demo", help="Automated supervisor demonstration over actual TCP")
    demo.add_argument("--step", action="store_true", help="Pause between experiments")
    demo.add_argument("--report", default="evidence/latest-demo.json")
    args = parser.parse_args()
    try:
        if args.command == "init":
            store = Store.create(args.db, LightSaber())
            print(f"Server initialized: {store.path}")
            print("Keep this database private: it contains server and registration secrets.")
        elif args.command == "register":
            password = getpass.getpass("New card password (at least 8 characters): ")
            if password != getpass.getpass("Repeat password: "):
                raise ValueError("Passwords do not match")
            card = Store(args.db).register(args.user, password, args.card)
            print(f"Registered {args.user}; PID={card['pid']}")
            print(f"Provisioned card: {args.card}")
        elif args.command == "server":
            if not 0 < args.ttl <= 300 or not 1 <= args.port <= 65535:
                raise ValueError("TTL must be 0-300 seconds and port 1-65535")
            def emit(event, **details):
                print(json.dumps({"time": datetime.now(timezone.utc).isoformat(),
                                  "event": event, **details}), flush=True)
            with Server(("127.0.0.1", args.port), Store(args.db), LightSaber(), emit, args.ttl) as service:
                print(f"SKEBA-CA listening on 127.0.0.1:{args.port}; Ctrl+C to stop", flush=True)
                service.serve_forever()
        elif args.command == "login":
            password = getpass.getpass("Card password: ")
            def trace(label, message):
                if args.trace:
                    print(label, json.dumps(message))
            key = login(("127.0.0.1", args.port), load_card(args.card), password, LightSaber(), trace=trace)
            print("ACCEPTED: server proof verified; client session key derived.")
            print(f"Session-key fingerprint: {fingerprint(key)}")
        elif args.command == "account":
            Store(args.db).set_active(args.user, args.status == "active")
            print(f"Account {args.user}: {args.status}")
        elif args.command == "demo":
            return 0 if run_demo(LightSaber(), args.step, args.report) else 1
    except Rejected as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
