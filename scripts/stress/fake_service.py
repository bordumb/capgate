#!/usr/bin/env python3
"""Local HTTPS fake service with independent ground-truth ledger and fault injection.

Shared by Trials 3, 4, and 5 to exercise Capgate's declarative connector engine
(`capgate-connector`) as a second, unrelated resource with zero changes to core
types, evaluator, or audit records.
"""

from __future__ import annotations

import http.server
import json
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def generate_local_ca_and_server_cert(cert_dir: Path) -> tuple[Path, Path, Path]:
    """Generate an ephemeral local CA and 127.0.0.1 server leaf cert using OpenSSL."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_pem = cert_dir / "ca.pem"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_pem = cert_dir / "server.pem"
    ext_cfg = cert_dir / "server.ext"

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_pem),
            "-days",
            "2",
            "-subj",
            "/CN=Capgate Stress Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )

    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    ext_cfg.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_pem),
            "-days",
            "2",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    return ca_pem, srv_pem, srv_key


def render_billing_connector_toml(port: int, name: str = "billing") -> str:
    """Declarative connector file targeting the local fake billing HTTPS service."""
    return f"""version = 1
name = "{name}"

[http]
origin = "https://127.0.0.1:{port}"
credential = {{ name = "api_key", send = "bearer" }}

[operation.refund]
id = 0
resource = "{{charge}}"
fields = {{ charge = "id", amount = "whole number", reason = ["duplicate", "fraudulent", "requested_by_customer"] }}
count = {{ field = "amount", unit = "usd_cents" }}

[operation.refund.check]
get = "/v1/charges/{{charge}}"
require = {{ currency = "usd" }}

[operation.refund.send]
post = "/v1/refunds"
header = {{ Idempotency-Key = "{{key}}" }}
form = {{ charge = "{{charge}}", amount = "{{amount}}", reason = "{{reason}}", "metadata[capgate]" = "{{key}}" }}
no_effect_status = [400, 402, 404, 422]

[operation.refund.find]
get = "/v1/refunds?charge={{charge}}&limit=100"
in = "data"
match = {{ amount = "{{amount}}", "metadata.capgate" = "{{key}}" }}
"""


@dataclass
class LedgerEntry:
    refund_id: str
    idempotency_key: str
    charge: str
    amount: int
    reason: str
    applied_at: float
    reply_dropped: bool


class FakeBillingService:
    """Local HTTPS billing service with independent ledger and deterministic fault injection."""

    def __init__(self, cert_dir: Path, expected_token: str = "cg_stress_secret_token_999") -> None:
        self.expected_token = expected_token
        self.ca_pem, self.srv_pem, self.srv_key = generate_local_ca_and_server_cert(cert_dir)
        self._lock = threading.Lock()
        self.ledger: list[LedgerEntry] = []
        self._by_key: dict[str, LedgerEntry] = {}
        self.duplicate_key_attempts: int = 0
        self.request_log: list[dict[str, Any]] = []
        self.drop_reply_charges: set[str] = set()
        self.slow_charges: dict[str, float] = {}
        self.fail_422_charges: set[str] = set()
        self._server: _ThreadedHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def start(self) -> int:
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def handle_one_request(self) -> None:
                try:
                    super().handle_one_request()
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    self.close_connection = True

            def _check_auth(self) -> bool:
                auth = self.headers.get("Authorization", "")
                if auth != f"Bearer {service.expected_token}":
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                return True

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    self.close_connection = True

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urllib.parse.urlparse(self.path)
                with service._lock:
                    service.request_log.append(
                        {"method": "GET", "path": self.path, "ts": time.time()}
                    )
                if parsed.path.startswith("/v1/charges/"):
                    charge = parsed.path[len("/v1/charges/") :]
                    self._send_json(200, {"id": charge, "currency": "usd", "status": "succeeded"})
                    return
                if parsed.path == "/v1/refunds":
                    qs = urllib.parse.parse_qs(parsed.query)
                    charge = qs.get("charge", [""])[0]
                    with service._lock:
                        data = [
                            {
                                "id": e.refund_id,
                                "charge": e.charge,
                                "amount": e.amount,
                                "reason": e.reason,
                                "metadata": {"capgate": e.idempotency_key},
                            }
                            for e in service.ledger
                            if not charge or e.charge == charge
                        ]
                    self._send_json(200, {"data": data})
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
                form = urllib.parse.parse_qs(raw_body)
                charge = form.get("charge", [""])[0]
                amount = int(form.get("amount", ["0"])[0])
                reason = form.get("reason", ["requested_by_customer"])[0]
                key = self.headers.get("Idempotency-Key") or form.get("metadata[capgate]", [""])[0]

                with service._lock:
                    service.request_log.append(
                        {
                            "method": "POST",
                            "path": self.path,
                            "charge": charge,
                            "amount": amount,
                            "key": key,
                            "ts": time.time(),
                        }
                    )
                    slow_secs = service.slow_charges.get(charge, 0.0)
                    should_422 = charge in service.fail_422_charges
                    should_drop = charge in service.drop_reply_charges

                if slow_secs > 0.0:
                    time.sleep(slow_secs)

                if should_422:
                    self._send_json(422, {"error": "charge_not_refundable"})
                    return

                with service._lock:
                    existing = service._by_key.get(key)
                    if existing is not None:
                        service.duplicate_key_attempts += 1
                        entry = existing
                    else:
                        entry = LedgerEntry(
                            refund_id=f"re_{len(service.ledger) + 1:05d}",
                            idempotency_key=key,
                            charge=charge,
                            amount=amount,
                            reason=reason,
                            applied_at=time.time(),
                            reply_dropped=should_drop,
                        )
                        service.ledger.append(entry)
                        service._by_key[key] = entry

                if should_drop:
                    # Drop the TCP connection abruptly after applying the effect so Capgate
                    # receives an interrupted reply and must treat the outcome as Unknown.
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    self.close_connection = True
                    return

                self._send_json(
                    200,
                    {
                        "id": entry.refund_id,
                        "charge": entry.charge,
                        "amount": entry.amount,
                        "reason": entry.reason,
                        "metadata": {"capgate": entry.idempotency_key},
                    },
                )

        server = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.srv_pem), keyfile=str(self.srv_key))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def total_spent(self) -> int:
        with self._lock:
            return sum(e.amount for e in self.ledger)

    def snapshot_ledger(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "refund_id": e.refund_id,
                    "idempotency_key": e.idempotency_key,
                    "charge": e.charge,
                    "amount": e.amount,
                    "reason": e.reason,
                    "applied_at": e.applied_at,
                    "reply_dropped": e.reply_dropped,
                }
                for e in self.ledger
            ]


class _ThreadedHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
