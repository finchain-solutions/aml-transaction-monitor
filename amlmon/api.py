"""HTTP API (standard library).

Screening key:  POST /v1/customers   POST /v1/screen
Analyst keys:   GET /v1/cases[?status=]   GET /v1/cases/{id}   POST /v1/cases/{id}/investigate
                POST /v1/cases/{id}/decide | /propose-sar | /approve-sar   GET /v1/audit/verify

Each analyst has a personal key, so the four-eyes rule cannot be bypassed by typing another name.
"""
import hmac
import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .engine import MonitorError

log = logging.getLogger(__name__)
MAX_BODY = 1_000_000


def build_handler(monitor, screening_key: str, analysts: dict):
    keys = [screening_key, *analysts.values()]
    if any(len(k) < 24 for k in keys) or len(set(keys)) != len(keys) or len(analysts) < 1:
        raise ValueError("Keys must be unique, at least 24 characters, with one per analyst")

    class Handler(BaseHTTPRequestHandler):
        server_version = "amlmon"

        def log_message(self, fmt, *args):
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status, body):
            data = json.dumps(body, indent=1, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _identity(self):
            header = self.headers.get("Authorization", "")
            given = header[7:].encode() if header.startswith("Bearer ") else b""
            if given and hmac.compare_digest(given, screening_key.encode()):
                return "screening", None
            for name, key in analysts.items():
                if given and hmac.compare_digest(given, key.encode()):
                    return "analyst", name
            return None, None

        def _guard(self, fn):
            try:
                return self._send(200, fn())
            except MonitorError as exc:
                return self._send(exc.status, {"error": str(exc)})
            except (KeyError, TypeError, ValueError, ArithmeticError) as exc:
                return self._send(400, {"error": f"Bad request: {exc}"})

        def do_GET(self):
            parts = urlsplit(self.path)
            path = parts.path.rstrip("/").split("/")[1:]
            if path == ["health"]:
                return self._send(200, {"ok": True})
            role, _ = self._identity()
            if role != "analyst":
                return self._send(401, {"error": "Analyst key required"})
            if path == ["v1", "cases"]:
                status = parse_qs(parts.query).get("status", ["open"])[0]
                return self._guard(lambda: monitor.cases(status))
            if len(path) == 3 and path[:2] == ["v1", "cases"]:
                return self._guard(lambda: monitor.case(path[2]))
            if path == ["v1", "audit", "verify"]:
                return self._guard(monitor.store.verify_audit)
            return self._send(404, {"error": "Not found"})

        def do_POST(self):
            path = urlsplit(self.path).path.rstrip("/").split("/")[1:]
            role, user = self._identity()
            if role is None:
                return self._send(401, {"error": "Unauthorized"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 <= length <= MAX_BODY:
                    return self._send(413, {"error": "Body too large"})
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "Body must be a JSON object"})
            if path == ["v1", "customers"]:
                return self._guard(lambda: (monitor.add_customer(
                    data["id"], data["name"], data["country"], data.get("expected_monthly", "0"),
                    data.get("kind", "individual"), data.get("risk", "standard")), {"id": data["id"]})[1])
            if path == ["v1", "screen"]:
                return self._guard(lambda: monitor.screen(data))
            if role != "analyst":
                return self._send(401, {"error": "Analyst key required"})
            if len(path) == 4 and path[:2] == ["v1", "cases"]:
                case_id, verb = path[2], path[3]
                actions = {
                    "investigate": lambda: monitor.investigate(case_id),
                    "decide": lambda: monitor.decide(case_id, user, data["decision"], data["note"]),
                    "propose-sar": lambda: monitor.propose_sar(case_id, user, data["narrative"]),
                    "approve-sar": lambda: monitor.approve_sar(case_id, user),
                }
                if verb in actions:
                    return self._guard(actions[verb])
            return self._send(404, {"error": "Not found"})

    return Handler


def make_server(monitor, host: str, port: int, screening_key: str, analysts: dict) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), build_handler(monitor, screening_key, analysts))
