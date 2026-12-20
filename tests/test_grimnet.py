"""GRIM Network Intelligence Engine — contract tests (stdlib unittest only).

Written defensively against the published module contract so signature
details (sync vs async scan, bool vs dict policy result, store method
names) do not make the suite brittle. Run: python3 -m unittest discover -s tests -v
"""
import asyncio
import inspect
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def maybe_await(value):
    if inspect.isawaitable(value):
        return asyncio.run(value)
    return value


def sample_result(port=22, state="open", service="ssh"):
    return {
        "job_id": "test-job-1",
        "engine": "native",
        "target_spec": "127.0.0.1",
        "started_at": "2026-12-20T00:00:00Z",
        "finished_at": "2026-12-20T00:00:01Z",
        "hosts": [{
            "host": "127.0.0.1", "hostname": "localhost", "state": "up",
            "os_guess": None,
            "ports": [{"port": port, "protocol": "tcp", "state": state,
                       "service": service, "product": "OpenSSH",
                       "version": "9.0", "banner": "SSH-2.0-Test",
                       "latency_ms": 1.0}],
        }],
    }


class BannerServer:
    """Local TCP listener that sends an SSH banner, like a real sshd."""

    def __enter__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.sendall(b"SSH-2.0-Test\r\n")
                conn.settimeout(0.5)
                try:
                    conn.recv(1024)
                except OSError:
                    pass
            except OSError:
                pass
            finally:
                conn.close()

    def __exit__(self, *exc):
        self._stop.set()
        self.sock.close()
        self.thread.join(timeout=2)


def run_scan(port):
    """Call scanner.scan tolerating positional/keyword and sync/async forms."""
    from grimnet import scanner
    attempts = [
        lambda: scanner.scan(["127.0.0.1"], [port]),
        lambda: scanner.scan("127.0.0.1", [port]),
        lambda: scanner.scan(targets=["127.0.0.1"], ports=[port]),
        lambda: scanner.scan(target="127.0.0.1", ports=[port]),
        lambda: scanner.scan("127.0.0.1", ports=[port]),
    ]
    last = None
    for attempt in attempts:
        try:
            return maybe_await(attempt())
        except TypeError as exc:  # wrong signature shape; try next
            last = exc
    raise last


def all_ports(result):
    if isinstance(result, dict):
        hosts = result.get("hosts") or []
    else:
        hosts = getattr(result, "hosts", []) or []
    ports = []
    for host in hosts:
        hp = host.get("ports") if isinstance(host, dict) else getattr(host, "ports", [])
        ports.extend(hp or [])
    return ports


def port_field(p, name):
    return p.get(name) if isinstance(p, dict) else getattr(p, name, None)


class TestParsing(unittest.TestCase):
    def test_parse_ports_list_and_range(self):
        from grimnet.scanner import parse_ports
        ports = list(parse_ports("22,80,443"))
        self.assertEqual(sorted(int(p) for p in ports), [22, 80, 443])
        ranged = sorted(int(p) for p in parse_ports("8000-8002"))
        self.assertEqual(ranged, [8000, 8001, 8002])

    def test_parse_targets_loopback_and_cidr(self):
        from grimnet.scanner import parse_targets
        targets = [str(t) for t in parse_targets("127.0.0.1")]
        self.assertIn("127.0.0.1", targets)
        cidr = [str(t) for t in parse_targets("127.0.0.0/30")]
        self.assertGreaterEqual(len(cidr), 1)
        self.assertTrue(all(t.startswith("127.0.0.") for t in cidr))


class TestPolicy(unittest.TestCase):
    def _validate(self, targets, authorized):
        from grimnet.policy import validate_scope
        for kwargs in ({"authorized": authorized},
                       {"authorized": authorized, "allow_public": authorized}):
            try:
                return validate_scope(targets, **kwargs)
            except TypeError:
                continue
        return validate_scope(targets)

    @staticmethod
    def _allowed(outcome):
        if outcome is None or outcome is True:
            return True
        if outcome is False:
            return False
        if isinstance(outcome, dict):
            for key in ("ok", "allowed", "valid", "permitted"):
                if key in outcome:
                    return bool(outcome[key])
            return not outcome.get("errors")
        return bool(getattr(outcome, "ok", getattr(outcome, "allowed", True)))

    def test_loopback_allowed_without_authorization_flag(self):
        try:
            outcome = self._validate(["127.0.0.1"], authorized=False)
        except Exception as exc:  # noqa: BLE001 - loopback must not be blocked
            self.fail(f"loopback scope rejected: {exc}")
        self.assertTrue(self._allowed(outcome))

    def test_public_blocked_without_authorization(self):
        try:
            outcome = self._validate(["8.8.8.8"], authorized=False)
        except Exception:
            return  # raising is a valid blocking behaviour
        self.assertFalse(self._allowed(outcome),
                         "public target must be blocked without authorization")

    def test_public_allowed_with_authorization(self):
        try:
            outcome = self._validate(["8.8.8.8"], authorized=True)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"authorized public scope rejected: {exc}")
        self.assertTrue(self._allowed(outcome))


class TestNativeScan(unittest.TestCase):
    def test_tcp_connect_scan_detects_open_ssh_banner(self):
        with BannerServer() as server:
            result = run_scan(server.port)
        ports = all_ports(result)
        self.assertTrue(ports, f"scan returned no ports: {result!r}")
        match = [p for p in ports if int(port_field(p, "port")) == server.port]
        self.assertTrue(match, f"scanned port missing from result: {ports!r}")
        self.assertEqual(str(port_field(match[0], "state")).lower(), "open")
        service = str(port_field(match[0], "service") or "").lower()
        banner = str(port_field(match[0], "banner") or "")
        self.assertTrue("ssh" in service or "SSH" in banner,
                        f"expected ssh service/banner, got service={service!r} banner={banner!r}")


class TestStore(unittest.TestCase):
    def test_store_round_trip(self):
        from grimnet.store import Store
        result = sample_result()
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "grimnet.db")
            try:
                store = Store(db)
            except TypeError:
                store = Store(path=db)
            if callable(getattr(store, "create_job", None)) and \
                    callable(getattr(store, "finish_job", None)):
                job_id = store.create_job(result["engine"], result["target_spec"])
                result = dict(result, job_id=job_id)
                store.finish_job(job_id, result)
            else:
                saver = next((getattr(store, n) for n in
                              ("save_job", "save_result", "add_job", "store_result",
                               "insert_job", "save", "add_result", "record_job")
                              if callable(getattr(store, n, None))), None)
                self.assertIsNotNone(saver, "Store exposes no save method")
                try:
                    saved = saver(result)
                except TypeError:
                    saved = saver(result["job_id"], result)
                job_id = saved if isinstance(saved, (str, int)) else result["job_id"]
            getter = next((getattr(store, n) for n in
                           ("get_job", "get_result", "load_job", "fetch_job",
                            "get", "load_result", "job")
                           if callable(getattr(store, n, None))), None)
            self.assertIsNotNone(getter, "Store exposes no get method")
            loaded = getter(job_id)
            self.assertIsNotNone(loaded, "saved job not found on round-trip")
            blob = loaded if isinstance(loaded, str) else json.dumps(loaded, default=str)
            self.assertIn("127.0.0.1", blob)
            close = getattr(store, "close", None)
            if callable(close):
                close()


class TestReport(unittest.TestCase):
    def test_json_xml_grepable_normal(self):
        from grimnet import report
        result = sample_result()
        parsed = json.loads(report.to_json(result))
        self.assertEqual(parsed["hosts"][0]["host"], "127.0.0.1")
        root = ET.fromstring(report.to_xml(result))  # must be well-formed XML
        self.assertIsNotNone(root)
        self.assertIn("127.0.0.1", report.to_grepable(result))
        self.assertIn("22", report.to_normal(result))

    def test_compare_detects_change(self):
        from grimnet.report import compare
        before = sample_result(port=22, state="open")
        after = sample_result(port=22, state="closed")
        after["job_id"] = "test-job-2"
        diff = compare(before, after)
        blob = diff if isinstance(diff, str) else json.dumps(diff, default=str)
        self.assertTrue(blob and blob not in ("{}", "[]", "null"),
                        "compare must report the open->closed change")
        self.assertIn("22", blob)


class TestMCP(unittest.TestCase):
    def _handle(self, request):
        from grimnet.mcp_server import handle_request
        return maybe_await(handle_request(request))

    def test_initialize_and_tools_list(self):
        init = self._handle({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "0"}},
        })
        self.assertIsInstance(init, dict)
        self.assertNotIn("error", init, f"initialize failed: {init}")
        self.assertIn("result", init)

        listing = self._handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                                "params": {}})
        self.assertNotIn("error", listing, f"tools/list failed: {listing}")
        tools = listing["result"]["tools"]
        names = {t["name"] for t in tools}
        for expected in ("get_capabilities", "validate_target_scope",
                         "create_scan_job", "get_scan_results"):
            self.assertIn(expected, names)

    def test_tools_registry_nonempty(self):
        from grimnet.mcp_server import TOOLS
        self.assertGreaterEqual(len(TOOLS), 5)


if __name__ == "__main__":
    unittest.main()
