"""Tiny local HTTP server for tests/sync-failure.sh (loopback only, inert text)."""
import http.server
import sys

GOOD_SHA256 = "".join(f"{i:064x}\n" for i in range(1, 201))
BAD_BODY = "410 Gone: legacy exports are no longer available.\nAuth-Key required.\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/good":
            self._send(200, GOOD_SHA256)
        elif self.path == "/gone":
            self._send(410, BAD_BODY)
        elif self.path == "/gone200":
            # Error text served with a 200 status: content validation must reject it.
            self._send(200, BAD_BODY)
        elif self.path == "/html":
            self._send(200, "<html><body>maintenance</body></html>\n")
        elif self.path == "/short":
            self._send(200, GOOD_SHA256.splitlines(True)[0])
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
    srv = http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    srv.serve_forever()
