"""GRIM Network v0.2 tests — raw engine, fingerprint, scripting, nettools, MCP.

Defensive by design: parallel agents land these modules independently, so a
missing module is a *skip with a clear reason*, never a false pass. Calls are
adapted to landed signatures via inspect (kwargs filtered to the real
parameter names, positional fallbacks). Everything that runs is real:
loopback listeners, real packet build/parse, real HTTP title fetch.

Run: python3 -m unittest tests.test_v02 -v   (or discover -s tests)
"""
import asyncio
import http.server
import importlib
import inspect
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def require_module(name):
    try:
        return importlib.import_module(name)
    except ImportError as exc:
        raise unittest.SkipTest(f"{name} not landed yet ({exc})")


def maybe_await(value):
    if inspect.isawaitable(value):
        return asyncio.run(value)
    return value


def call_flex(fn, pool=None, positional_variants=()):
    """Call fn adapting to its landed signature.

    pool: dict of candidate kwargs (filtered to real parameter names).
    positional_variants: tuples tried in order if kwargs call fails.
    """
    pool = pool or {}
    try:
        sig = inspect.signature(fn)
        params = sig.parameters
        if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            kwargs = dict(pool)
        else:
            kwargs = {k: v for k, v in pool.items() if k in params}
        # Fill required params positionally from variants if kwargs incomplete.
        required = [n for n, p in params.items()
                    if p.default is inspect.Parameter.empty
                    and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        if all(r in kwargs for r in required):
            return maybe_await(fn(**kwargs))
    except (ValueError, TypeError):
        pass
    last = None
    for args in positional_variants:
        try:
            return maybe_await(fn(*args))
        except TypeError as exc:  # wrong arity/shape — try next variant
            last = exc
    if last is not None:
        raise last
    return maybe_await(fn())


def first_attr(mod, names):
    for n in names:
        if hasattr(mod, n):
            return getattr(mod, n)
    return None


def as_text(obj):
    return repr(obj).lower()


class HttpTitleServer:
    """Real local HTTP server with a known <title> and Server header."""

    TITLE = "GRIM-TEST-TITLE"

    def __enter__(self):
        title = self.TITLE

        class Handler(http.server.BaseHTTPRequestHandler):
            server_version = "GRIMTestHTTP/2.0"
            sys_version = ""

            def do_GET(self):
                body = (f"<html><head><title>{title}</title></head>"
                        f"<body>grim</body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class EchoServer:
    """Real local TCP echo listener for ncat-style tests."""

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
            with conn:
                conn.settimeout(2)
                try:
                    data = conn.recv(4096)
                    if data:
                        conn.sendall(b"echo:" + data)
                except OSError:
                    pass

    def __exit__(self, *exc):
        self._stop.set()
        self.sock.close()


class TestRawEngine(unittest.TestCase):
    def setUp(self):
        self.mod = require_module("grimnet.raw_engine")

    def test_scan_types_cover_nmap_family(self):
        types = first_attr(self.mod, ["SCAN_TYPES", "scan_types"])
        self.assertIsNotNone(types, "raw_engine must expose SCAN_TYPES")
        names = {str(t).lower().replace("-", "_") for t in types}
        # Nmap raw family: at minimum SYN + one stealth type + ACK/UDP or ICMP.
        self.assertTrue(any("syn" in n for n in names), f"no SYN in {names}")
        stealth = [n for n in names if any(k in n for k in ("fin", "xmas", "null", "maimon"))]
        self.assertTrue(stealth, f"no FIN/Xmas/NULL/Maimon in {names}")

    def test_capability_reported_honestly(self):
        cap = first_attr(self.mod, ["capability", "capabilities", "raw_capability"])
        if cap is None:
            self.skipTest("raw_engine.capability not landed yet")
        result = call_flex(cap) if callable(cap) else cap
        self.assertIsInstance(result, dict)
        text = as_text(result)
        self.assertTrue(any(k in text for k in ("raw", "root", "cap_net_raw", "available", "supported")),
                        f"capability dict lacks privilege info: {result}")

    def test_build_and_parse_packet_round_trip(self):
        build = first_attr(self.mod, ["build_packet", "build_tcp_packet",
                                      "build_syn_packet", "make_packet", "craft_packet"])
        parse = first_attr(self.mod, ["parse_packet", "parse_tcp_packet", "dissect_packet"])
        if build is None or parse is None:
            self.skipTest("raw_engine build/parse packet helpers not landed yet")
        pool = {"src_ip": "127.0.0.1", "dst_ip": "127.0.0.1", "src": "127.0.0.1",
                "dst": "127.0.0.1", "target": "127.0.0.1", "host": "127.0.0.1",
                "src_port": 44444, "dst_port": 80, "sport": 44444, "dport": 80,
                "port": 80, "flags": "SYN", "tcp_flags": "SYN", "seq": 12345,
                "scan_type": "syn", "protocol": "tcp"}
        variants = [("127.0.0.1", "127.0.0.1", 44444, 80),
                    ("127.0.0.1", 80), (80,), ()]
        packet = call_flex(build, pool, variants)
        if isinstance(packet, (bytearray, memoryview)):
            packet = bytes(packet)
        self.assertIsInstance(packet, bytes, f"build returned {type(packet)}")
        self.assertGreaterEqual(len(packet), 40, "IP+TCP header must be >= 40 bytes")
        parsed = call_flex(parse, {"packet": packet, "data": packet, "raw": packet},
                           [(packet,)])
        text = as_text(parsed)
        self.assertIn("80", text, f"parsed packet should show dst port 80: {parsed}")
        self.assertTrue(any(k in text for k in ("syn", "flag", "tcp")),
                        f"parsed packet should show flags/protocol: {parsed}")


class TestScripting(unittest.TestCase):
    def setUp(self):
        self.mod = require_module("grimnet.scripting")

    def test_script_inventory_at_least_20(self):
        scripts = first_attr(self.mod, ["SCRIPTS", "scripts"])
        if scripts is None:
            lister = first_attr(self.mod, ["list_scripts", "available_scripts"])
            self.assertIsNotNone(lister, "scripting must expose SCRIPTS or list_scripts")
            scripts = call_flex(lister)
        if isinstance(scripts, dict):
            names = list(scripts.keys())
        else:
            names = [s.get("name", s) if isinstance(s, dict) else getattr(s, "name", s)
                     for s in scripts]
        self.assertGreaterEqual(len(names), 20, f"only {len(names)} scripts: {names}")
        lowered = {str(n).lower() for n in names}
        self.assertIn("http-title", lowered)

    def test_list_scripts_callable(self):
        lister = first_attr(self.mod, ["list_scripts", "available_scripts"])
        if lister is None:
            self.skipTest("scripting.list_scripts not landed yet")
        result = call_flex(lister)
        self.assertGreaterEqual(len(result), 20)

    def test_http_title_against_local_listener(self):
        runner = first_attr(self.mod, ["run_scripts", "run_script", "execute_scripts"])
        if runner is None:
            self.skipTest("scripting.run_scripts not landed yet")
        with HttpTitleServer() as srv:
            pool = {"host": "127.0.0.1", "target": "127.0.0.1", "ip": "127.0.0.1",
                    "port": srv.port, "ports": [srv.port],
                    "scripts": ["http-title"], "script": "http-title",
                    "script_names": ["http-title"], "names": ["http-title"],
                    "timeout": 5}
            variants = [("127.0.0.1", srv.port, ["http-title"]),
                        ("127.0.0.1", ["http-title"], srv.port),
                        ("127.0.0.1", srv.port, "http-title"),
                        (["http-title"], "127.0.0.1", srv.port)]
            result = call_flex(runner, pool, variants)
        self.assertIn(HttpTitleServer.TITLE.lower(), as_text(result),
                      f"http-title output missing page title: {result}")


class TestNetTools(unittest.TestCase):
    def setUp(self):
        self.mod = require_module("grimnet.nettools")

    def test_interfaces_nonempty(self):
        fn = first_attr(self.mod, ["interfaces", "list_interfaces", "get_interfaces"])
        if fn is None:
            self.skipTest("nettools.interfaces not landed yet")
        result = call_flex(fn)
        self.assertTrue(result, "interfaces() returned empty")
        self.assertTrue(any(k in as_text(result) for k in ("lo", "127.0.0.1", "eth", "wlan", "en")),
                        f"no loopback/real interface in {result}")

    def test_ncat_connect_loopback_echo(self):
        fn = first_attr(self.mod, ["ncat_connect", "connect", "tcp_connect"])
        if fn is None:
            self.skipTest("nettools.ncat_connect not landed yet")
        with EchoServer() as srv:
            pool = {"host": "127.0.0.1", "target": "127.0.0.1", "port": srv.port,
                    "data": b"grim-ping\n", "message": "grim-ping\n",
                    "send": b"grim-ping\n", "payload": b"grim-ping\n",
                    "timeout": 5, "recv_timeout": 5}
            variants = [("127.0.0.1", srv.port, b"grim-ping\n"),
                        ("127.0.0.1", srv.port, "grim-ping\n"),
                        ("127.0.0.1", srv.port)]
            result = call_flex(fn, pool, variants)
            if hasattr(result, "recv"):  # returned a live socket
                try:
                    result.sendall(b"grim-ping\n")
                    result = result.recv(4096)
                finally:
                    result.close()
        self.assertIn("echo", as_text(result), f"ncat echo missing: {result!r}")
        self.assertIn("grim-ping", as_text(result))

    def test_dns_resolve_localhost(self):
        fn = first_attr(self.mod, ["dns_resolve", "resolve", "dns_lookup"])
        if fn is None:
            self.skipTest("nettools.dns_resolve not landed yet")
        result = call_flex(fn, {"host": "localhost", "name": "localhost",
                                "hostname": "localhost", "target": "localhost"},
                           [("localhost",)])
        self.assertIn("127.0.0.1", as_text(result))


class TestFingerprint(unittest.TestCase):
    def setUp(self):
        self.mod = require_module("grimnet.fingerprint")

    def test_identify_http_service(self):
        fn = first_attr(self.mod, ["identify_service", "identify", "fingerprint_service"])
        if fn is None:
            self.skipTest("fingerprint.identify_service not landed yet")
        with HttpTitleServer() as srv:
            pool = {"host": "127.0.0.1", "target": "127.0.0.1", "ip": "127.0.0.1",
                    "port": srv.port, "timeout": 5, "banner": None}
            variants = [("127.0.0.1", srv.port), (srv.port,)]
            result = call_flex(fn, pool, variants)
        self.assertIn("http", as_text(result), f"service not identified as http: {result}")

    def test_os_fingerprint_returns_labelled_guess(self):
        fn = first_attr(self.mod, ["os_fingerprint", "fingerprint_os", "detect_os"])
        if fn is None:
            self.skipTest("fingerprint.os_fingerprint not landed yet")
        result = call_flex(fn, {"host": "127.0.0.1", "target": "127.0.0.1",
                                "ip": "127.0.0.1", "timeout": 5},
                           [("127.0.0.1",)])
        # Must be a dict/None with honest confidence labelling, never a bare claim.
        if result is not None:
            text = as_text(result)
            self.assertTrue(any(k in text for k in
                                ("confidence", "guess", "ttl", "unknown", "basis", "accuracy")),
                            f"os_fingerprint lacks confidence labelling: {result}")


# Candidate v0.2 MCP tool names (any naming convention the MCP agent lands).
NEW_TOOL_CANDIDATES = {
    "list_scripts", "run_script", "run_scripts", "script_scan",
    "ncat_connect", "ncat_listen", "nping", "ping_host", "traceroute",
    "get_interfaces", "list_interfaces", "list_routes", "get_routes",
    "dns_resolve", "resolve_dns", "raw_scan", "os_fingerprint",
    "identify_service", "service_fingerprint", "create_api_key",
    "list_api_keys", "revoke_api_key", "get_agent_permissions",
    "list_agents", "revoke_agent_access", "get_scan_profile",
}


class TestMCPv02Tools(unittest.TestCase):
    def test_tools_list_contains_new_tools(self):
        mcp = require_module("grimnet.mcp_server")
        handle = getattr(mcp, "handle_request", None)
        self.assertIsNotNone(handle, "mcp_server.handle_request missing")
        resp = handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = resp["result"]["tools"]
        names = {t["name"] for t in tools}
        if len(names) <= 14:
            self.skipTest(f"v0.2 MCP tools not landed yet (still {len(names)} tools)")
        found = names & NEW_TOOL_CANDIDATES
        self.assertGreaterEqual(len(found), 5,
                                f"expected >=5 new v0.2 tools, found {sorted(found)} "
                                f"of {sorted(names)}")
        self.assertGreaterEqual(len(names), 20, f"expected ~25 tools, got {len(names)}")
        for tool in tools:  # every tool stays typed
            self.assertIn("inputSchema", tool, f"tool {tool.get('name')} untyped")


if __name__ == "__main__":
    unittest.main()
