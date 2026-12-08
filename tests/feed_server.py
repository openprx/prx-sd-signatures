"""Tiny local HTTP server for tests/sync-failure.sh (loopback only, inert text).

Usage: feed_server.py PORT EXPECTED_AUTH_KEY HIT_LOG
Every request path is appended to HIT_LOG (no headers), so the test can check which
URLs were contacted. Paths under /auth/ answer 403 unless the Auth-Key header equals
EXPECTED_AUTH_KEY.
"""
import http.server
import sys

GOOD_SHA256 = "".join(f"{i:064x}\n" for i in range(1, 201))
BAD_BODY = "410 Gone: legacy exports are no longer available.\nAuth-Key required.\n"

# IPsum format: address, tab, score. Includes private and loopback entries that must be dropped.
IPSUM = "# IPsum test list\n" + "".join(f"45.33.{i}.7\t3\n" for i in range(1, 31)) \
    + "10.1.2.3\t5\n192.168.1.1\t4\n127.0.0.1\t9\n"
# FireHOL-style netset: public CIDRs plus bogons that must be dropped.
NETSET = "# netset test list\n8.8.8.0/24\n5.6.7.8\n" \
    + "".join(f"81.2.{i}.0/24\n" for i in range(1, 11)) \
    + "0.0.0.0/8\n0.0.0.0/0\n224.0.0.0/3\n172.0.0.0/8\n100.64.0.0/10\n169.254.0.0/16\n"
NETSET_BAD_OCTET = NETSET + "999.999.999.999/99\n"
NETSET_WIDE_PREFIX = NETSET + "64.0.0.0/4\n"
DOMAINS = "Site\n" + "".join(f"bad{i}.example.com\n" for i in range(1, 21))
URLS = "".join(f"http://bad{i}.example.net/payload.exe\n" for i in range(1, 61))

PLAIN = {
    "/good": GOOD_SHA256,
    "/gone200": BAD_BODY,
    "/html": "<html><body>maintenance</body></html>\n",
    "/short": GOOD_SHA256.splitlines(True)[0],
    # A plain bad line without markup: reaches the line-format check on its own.
    "/badline": GOOD_SHA256 + "not-a-hash\n",
    "/upper": GOOD_SHA256.upper(),
    "/nul": GOOD_SHA256[:70] + "\0" + GOOD_SHA256[70:],
    "/redirect-target": GOOD_SHA256,
    "/ip/ipsum": IPSUM,
    "/ip/netset": NETSET,
    "/ip/bad-octet": NETSET_BAD_OCTET,
    "/ip/wide-prefix": NETSET_WIDE_PREFIX,
    "/domains": DOMAINS,
}
AUTH = {
    "/auth/sha256": GOOD_SHA256,
    "/auth/urls": URLS,
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(HIT_LOG, "a", encoding="utf-8") as log:
            log.write(self.path + "\n")
        if self.path == "/gone":
            self._send(410, BAD_BODY)
        elif self.path == "/auth/redirect":
            # A redirect on an authenticated request must not be followed.
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{PORT}/redirect-target")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path in AUTH:
            if self.headers.get("Auth-Key") == EXPECTED_KEY:
                self._send(200, AUTH[self.path])
            else:
                self._send(403, "forbidden\n")
        elif self.path in PLAIN:
            self._send(200, PLAIN[self.path])
        else:
            self._send(404, "not found\n")

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    PORT = int(sys.argv[1])
    EXPECTED_KEY = sys.argv[2]
    HIT_LOG = sys.argv[3]
    srv = http.server.HTTPServer(("127.0.0.1", PORT), Handler)
    srv.serve_forever()
