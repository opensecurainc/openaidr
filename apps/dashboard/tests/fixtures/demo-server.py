"""Disposable HTTPS tenant and real telemetry for dashboard browser tests."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import runpy
import secrets
import select
import signal
import ssl
import socket
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
verify_runtime = runpy.run_path(str(Path(__file__).with_name("browser-runtime.py")))["prepare"]()

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo
import uvicorn

from openaidr.server.app import create_app
from openaidr import __version__
from openaidr.server.auth import hash_password
from openaidr.server.config import Config
from openaidr.server.store import Store


def sample_exports():
    # Two services let the browser check filtered counts against the complete set.
    for service, event, session_key in (("claude-code", "claude_code.user_prompt", "session.id"),
                                        ("codex-cli", "codex.user_prompt", "conversation.id")):
        resource = {"attributes": [
            {"key": "service.name", "value": {"stringValue": service}},
            {"key": "openaidr.demo", "value": {"boolValue": True}},
        ]}
        session = str(uuid4())
        now = time.time_ns()
        logs = [{"timeUnixNano": str(now - i), "eventName": event, "attributes": [
            {"key": "openaidr.demo", "value": {"boolValue": True}},
            {"key": session_key, "value": {"stringValue": session}},
            {"key": "prompt_length", "value": {"intValue": str(i + 1)}},
        ]} for i in range(15)]
        yield "logs", {"resourceLogs": [{"resource": resource, "scopeLogs": [{"logRecords": logs}]}]}
        points = [{"timeUnixNano": str(now - i), "asInt": str(i)} for i in range(10)]
        metric = {"name": "browser.sample", "gauge": {"dataPoints": points}}
        yield "metrics", {"resourceMetrics": [{"resource": resource, "scopeMetrics": [{"metrics": [metric]}]}]}
        spans = [{"name": "browser.span", "traceId": uuid4().hex, "spanId": secrets.token_hex(8),
                  "startTimeUnixNano": str(now - i - 1), "endTimeUnixNano": str(now - i)} for i in range(5)]
        yield "traces", {"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": spans}]}]}


def loopback_origin(value, scheme):
    parsed = urlsplit(value)
    if (parsed.scheme != scheme or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in {"", "/"}):
        raise ValueError("Dashboard fixtures require a loopback frontend origin")
    return value.rstrip("/")


def certificate(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Dashboard browser fixture")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost"),
            ]), critical=False).sign(key, hashes.SHA256()))
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path


def dashboard_proxy(frontend, backend, stopped):
    target = urlsplit(frontend)
    frontend_address = (target.hostname, target.port or 80)

    class ProxyServer(ThreadingHTTPServer):
        def finish_request(self, request, client_address):
            # Browsers preconnect before sending TLS. Handshake in this connection's
            # thread so an idle preconnect cannot block other accepted requests.
            with self.tls_context.wrap_socket(request, server_side=True) as connection:
                super().finish_request(connection, client_address)

    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def request(self):
            if not self.path.startswith("/") or self.path.startswith("//"):
                self.send_error(400)
                return
            if self.headers.get("Upgrade", "").lower() == "websocket":
                self.close_connection = True
                with socket.create_connection(frontend_address, timeout=10) as upstream:
                    headers = "".join(f"{name}: {value}\r\n" for name, value in self.headers.items())
                    upstream.sendall((f"{self.command} {self.path} HTTP/1.1\r\n" + headers + "\r\n").encode())
                    while not stopped.is_set():
                        readable, _, _ = select.select([self.connection, upstream], [], [], 1)
                        for source in readable:
                            data = source.recv(65536)
                            if not data:
                                return
                            (upstream if source is self.connection else self.connection).sendall(data)
                return
            path = urlsplit(self.path).path
            address = backend if path.startswith(("/api/", "/ingest/", "/otlp/")) or path == "/readyz" else frontend_address
            connection = HTTPConnection(*address, timeout=60)
            try:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                connection.request(self.command, self.path, body=body, headers=dict(self.headers))
                result = connection.getresponse()
                content = result.read()
                self.send_response(result.status)
                for name, value in result.getheaders():
                    if name.lower() not in {"content-length", "transfer-encoding", "connection"}:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(content)
            finally:
                connection.close()

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = request

    return ProxyServer(("127.0.0.1", 0), Proxy)


def external_transports(tenant):
    sync = httpx.HTTPTransport.handle_request
    asynchronous = httpx.AsyncHTTPTransport.handle_async_request

    def intelligence(request):
        assert request.url.host == "intelligence.example.test", "Unexpected external fixture request"
        if request.method == "GET" and request.url.path == "/v1/capabilities":
            return httpx.Response(200, json={"tenant_id": tenant, "build": __version__,
                "provider_access": "not_checked", "investigation_worker": "not_checked",
                "capabilities": {name: "provider_unconfigured" for name in [
                    "url_reputation", "package_vulnerabilities", "guardrail", "application_research", "assistant",
                    "rule_generation", "overview_summaries", "session_summaries", "skill_assessment", "investigations",
                ]}})
        return httpx.Response(503, json={"error": "The browser fixture has no model provider"})

    def handle(transport, request):
        if request.url.host in {"127.0.0.1", "localhost", "::1"}:
            return sync(transport, request)
        return intelligence(request)

    async def handle_async(transport, request):
        if request.url.host in {"127.0.0.1", "localhost", "::1"}:
            return await asynchronous(transport, request)
        return intelligence(request)

    return handle, handle_async


def main():
    database = os.environ["OPENAIDR_TEST_DATABASE_URL"]
    parameters = conninfo_to_dict(database)
    if (parameters.get("host") not in {"127.0.0.1", "localhost", "::1"}
            or parameters.get("hostaddr", "127.0.0.1") not in {"127.0.0.1", "::1"}):
        raise ValueError("Dashboard fixtures require a disposable loopback PostgreSQL database")
    frontend = loopback_origin(os.environ.get("OPENAIDR_DEMO_FRONTEND", "http://127.0.0.1:1422"), "http")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    schema = "dashboard_demo_browser_" + uuid4().hex
    with psycopg.connect(database, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {schema}")
    store = None
    server = None
    thread = None
    listener = socket.socket()
    stopped = threading.Event()
    proxy = None
    proxy_thread = None
    transports = ExitStack()
    try:
        store = Store(make_conninfo(database, options=f"-c search_path={schema}"))
        store.migrate()
        tenant = store.bootstrap_tenant("Dashboard browser fixture", "dashboard-demo-ci")["tenant"]
        credentials = {"email": "demo-ci@example.invalid", "password": secrets.token_urlsafe(32)}
        store.create_user(tenant["id"], credentials["email"], "Demo CI operator",
                          hash_password(credentials["password"]), "owner")
        enrollment = store.create_enrollment_token(tenant["id"], "Browser fixture", 3600, 1)
        sensor, token, _ = store.enroll_sensor({"enrollment_token": enrollment["token"],
            "label": "Linux demo sensor", "hostname": "demo-ci", "os": "linux", "arch": "amd64", "user": "ci"})
        store.record_heartbeat(sensor["id"], {"telemetry_queue_depth": 0})
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        proxy = dashboard_proxy(frontend, listener.getsockname(), stopped)
        origin = f"https://127.0.0.1:{proxy.server_port}"
        config = Config(database_url=store.url, public_url=origin, tenant_id=tenant["id"],
                        cost_processing=False, application_classification=False, osv_assessment=False,
                        session_detection_scheduling=False, intelligence_origin="https://intelligence.example.test",
                        intelligence_api_key="oasc_" + "a" * 32 + "." + "b" * 43)
        config.set_services("api,ingest")
        sync, asynchronous = external_transports(tenant["id"])
        transports.enter_context(patch.object(httpx.HTTPTransport, "handle_request", sync))
        transports.enter_context(patch.object(httpx.AsyncHTTPTransport, "handle_async_request", asynchronous))
        app = create_app(config, store, customer=True)
        with tempfile.TemporaryDirectory(prefix="openaidr-dashboard-demo-") as temporary:
            key, cert = certificate(Path(temporary))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            proxy.tls_context = context
            proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            proxy_thread.start()
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", log_level="warning",
                access_log=False, timeout_graceful_shutdown=5))
            thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            thread.start()
            deadline = time.monotonic() + 30
            while not server.started:
                if not thread.is_alive() or time.monotonic() >= deadline:
                    raise RuntimeError("Dashboard fixture server did not start")
                time.sleep(0.05)
            with httpx.Client(base_url=origin, verify=ssl.create_default_context(cafile=str(cert)),
                              trust_env=False, timeout=30) as client:
                for kind, payload in sample_exports():
                    result = client.post("/otlp/v1/" + kind, json=payload,
                        headers={"Authorization": "Bearer " + token, "X-OpenAIDR-Batch-Id": str(uuid4())})
                    result.raise_for_status()
            print(json.dumps({"origin": origin, "credentials": credentials}), flush=True)
            try:
                sys.stdin.read()
            finally:
                server.should_exit = True
                thread.join(timeout=10)
    finally:
        stopped.set()
        if proxy is not None:
            if proxy_thread is not None:
                proxy.shutdown()
                proxy_thread.join(timeout=5)
            proxy.server_close()
        if server is not None:
            server.should_exit = True
        if thread is not None:
            thread.join(timeout=10)
        transports.close()
        listener.close()
        if store is not None:
            store.close()
        with psycopg.connect(database, autocommit=True) as connection:
            connection.execute(f"DROP SCHEMA {schema} CASCADE")


if __name__ == "__main__":
    try:
        main()
    finally:
        verify_runtime()
