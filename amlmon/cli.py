"""Command line: amlmon {demo, serve, audit-verify, keygen}."""
import argparse
import json
import logging
import os
import secrets
import sys


def _monitor(args):
    from .engine import Monitor
    from .screening import Screener
    from .store import Store
    config = None
    if args.rules:
        with open(args.rules, encoding="utf-8") as fh:
            config = json.load(fh)
    investigator = None
    if args.claude:
        from .investigator import ClaudeInvestigator
        investigator = ClaudeInvestigator()
    return Monitor(Store(args.database), Screener.from_csv(args.sanctions, args.wallets), config, investigator)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="amlmon", description="AML transaction monitoring with an AI investigator")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="synthetic customers and laundering patterns, offline")
    demo.add_argument("--claude", action="store_true", help="let Claude write the investigation reports")
    serve = sub.add_parser("serve", help="run the HTTP API")
    verify = sub.add_parser("audit-verify", help="check the audit log's hash chain")
    for p in (serve, verify):
        p.add_argument("--database", default="amlmon.db")
        p.add_argument("--rules")
        p.add_argument("--sanctions", help="CSV: id,name,aliases,country,program")
        p.add_argument("--wallets", help="CSV: address,risk,source")
        p.add_argument("--claude", action="store_true")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8095)
    sub.add_parser("keygen", help="print fresh API keys")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)

    if args.command == "demo":
        from .demo import run
        run(use_claude=args.claude)
        return 0
    if args.command == "keygen":
        print(f"AMLMON_SCREENING_KEY={secrets.token_urlsafe(32)}")
        print(f"AMLMON_ANALYSTS=olena:{secrets.token_urlsafe(32)},ivan:{secrets.token_urlsafe(32)}")
        return 0
    if args.command == "audit-verify":
        result = _monitor(args).store.verify_audit()
        print(json.dumps(result, indent=1))
        return 0 if result["ok"] else 1

    if not args.sanctions:
        parser.error("serve needs --sanctions: screening against an empty list would pass everyone")
    from .api import make_server
    analysts = dict(item.split(":", 1) for item in os.environ.get("AMLMON_ANALYSTS", "").split(",") if ":" in item)
    server = make_server(_monitor(args), args.host, args.port, os.environ.get("AMLMON_SCREENING_KEY", ""), analysts)
    logging.info("listening on http://%s:%s", *server.server_address[:2])
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
