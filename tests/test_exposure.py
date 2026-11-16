"""External exposure check against a local test server: exposed files confirmed by content, CORS, cookies, headers; soft-404s ignored."""
import http.server, os, socketserver, sys, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine import exposure

exposure.GAP = 0   # no politeness delay against a local test server


def make(vuln):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "web"; sys_version = ""
        def log_message(self, *a): pass
        def _send(self, code, body=b"", extra=()):
            self.send_response(code)
            for k, v in extra: self.send_header(k, v)
            self.send_header("Content-Length", str(len(body))); self.end_headers()
            if self.command != "HEAD": self.wfile.write(body)
        def do_GET(self):
            hdr = [("Content-Type", "text/html")]
            if vuln:
                hdr += [("Server", "Apache/2.4.49"), ("Set-Cookie", "PHPSESSID=abc; Path=/")]
                o = self.headers.get("Origin")
                if o: hdr += [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")]
            else:
                hdr += [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]
            if self.path == "/.env" and vuln: return self._send(200, b"DB_PASSWORD=hunter2hunter2\n", hdr)
            if self.path == "/.well-known/security.txt": return self._send(200, b"Contact: mailto:a@b.example\n", hdr)
            if self.path in ("/", "/index.html"): return self._send(200, b"<html>home</html>", hdr)
            if self.path == "/soft" or not vuln: return self._send(404, b"nope", hdr)
            return self._send(200, b"<html>custom page, never an error</html>", hdr)   # soft-404 on every other path
        do_OPTIONS = do_GET
    srv = socketserver.TCPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Exposure(unittest.TestCase):
    def test_vulnerable_site(self):
        srv = make(True)
        try:
            fs, info = exposure.audit(f"http://127.0.0.1:{srv.server_address[1]}")
        finally: srv.shutdown(); srv.server_close()
        rules = {f["rule"] for f in fs}
        for want in ("EXPO-ENV-FILE", "EXPO-CORS-REFLECT", "EXPO-COOKIE-FLAGS", "EXPO-VERSION-LEAK", "EXPO-NO-HTTPS"): self.assertIn(want, rules)
        self.assertNotIn("EXPO-GIT-DIR", rules)       # soft-404 (HTTP 200 for every path) must not create false findings
        self.assertNotIn("hunter2", str(fs))           # values are never copied into findings
        self.assertLessEqual(info["requests"], 45)

    def test_hardened_site_is_quiet_about_headers_and_files(self):
        srv = make(False)
        try:
            fs, _ = exposure.audit(f"http://127.0.0.1:{srv.server_address[1]}")
        finally: srv.shutdown(); srv.server_close()
        rules = {f["rule"] for f in fs}
        self.assertFalse(rules - {"EXPO-NO-HTTPS"}, rules)


if __name__ == "__main__":
    unittest.main()
