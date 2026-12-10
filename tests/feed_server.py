"""Tiny local HTTP server for tests/sync-failure.sh (loopback only, inert text).

Usage: feed_server.py PORT EXPECTED_AUTH_KEY HIT_LOG
Every request path is appended to HIT_LOG (no headers, the expected key replaced by
<KEY>), so the test can check which URLs were contacted. Paths under /auth/ and the
query API path answer 403 unless the Auth-Key header equals EXPECTED_AUTH_KEY; the
export paths /<service>/v2/files/exports/<key>/<file> answer 401 unless <key> equals
EXPECTED_AUTH_KEY, like the abuse.ch file exports.
"""
import http.server
import io
import sys
import time
import zipfile

# MalwareBazaar recent.csv layout: quoted fields separated by ", ", "#" header lines.
MB_HEADER = (
    "################################################################\n"
    "# MalwareBazaar recent malware samples (CSV)                   #\n"
    '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",'
    '"file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n'
)
GOOD_SHA256 = MB_HEADER + "".join(
    f'"2026-12-10 08:00:00", "{i:064x}", "{i:032x}", "{i:040x}", "anon", "s{i}.exe", '
    f'"exe", "application/x-dosexec", "AgentTesla", "n/a", "n/a", "n/a", "n/a", "n/a"\n'
    for i in range(1, 201)
) + "# END\n"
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
# URLhaus recent.csv layout: id, dateadded, url, url_status, ..., urlhaus_link, reporter.
URLS = (
    "# abuse.ch URLhaus Database Dump (CSV - recent URLs)\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    + "".join(
        f'"{i}","2026-12-10 08:00:00","http://bad{i}.example.net/payload.exe","online",'
        f'"2026-12-10 08:00:00","malware_download","elf,mips","https://urlhaus.abuse.ch/url/{i}/","anon"\n'
        for i in range(1, 61)
    )
    # A URL with an escaped quote does not parse and is skipped.
    + '"99","2026-12-10 08:00:00","http://odd.example.net/a""b","online","","malware_download","",'
    '"https://urlhaus.abuse.ch/url/99/","anon"\n'
)
# URLhaus /v1/payloads/recent/ (JSON): 30 payloads.
PAYLOADS = '{"query_status": "ok", "payloads": [' + ", ".join(
    f'{{"md5_hash": "{i:032x}", "sha256_hash": "{i + 5000:064x}", "file_type": "exe", '
    f'"urlhaus_download": "https:\\/\\/urlhaus-api.abuse.ch\\/v1\\/download\\/{i + 5000:064x}\\/"}}'
    for i in range(1, 31)
) + "]}"
# ThreatFox full.csv: first_seen_utc, ioc_id, ioc_value, ioc_type, ... 60 MD5 rows (some
# upper case), 20 SHA-256 rows and 10 domain rows.
THREATFOX_CSV = (
    '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware",'
    '"malware_alias","malware_printable","last_seen_utc","confidence_level","reference",'
    '"tags","anonymous","reporter"\n'
    + "".join(
        f'"2026-12-10 08:00:00", "{i}", "{(f"{i + 7000:032x}").upper() if i % 2 else f"{i + 7000:032x}"}", '
        f'"md5_hash", "payload", "win.agent_tesla", "", "Agent Tesla", "", "100", "", "", "0", "anon"\n'
        for i in range(1, 61)
    )
    + "".join(
        f'"2026-12-10 08:00:00", "{i}", "{i + 8000:064x}", "sha256_hash", "payload", "x", "", "X", "", '
        f'"100", "", "", "0", "anon"\n'
        for i in range(61, 81)
    )
    + "".join(
        f'"2026-12-10 08:00:00", "{i}", "c2-{i}.example.org", "domain", "botnet_cc", "x", "", "X", "", '
        f'"100", "", "", "0", "anon"\n'
        for i in range(81, 91)
    )
)


def zipped(name, text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, text)
    return buf.getvalue()


THREATFOX_ZIP = zipped("full.csv", THREATFOX_CSV)
# Key-in-path exports: /<service>/v2/files/exports/<key>/<file>
EXPORTS = {
    ("mb", "recent.csv"): GOOD_SHA256.encode(),
    ("urlhaus", "recent.csv"): URLS.encode(),
    ("threatfox", "full.csv.zip"): THREATFOX_ZIP,
}

PLAIN = {
    "/good": GOOD_SHA256,
    "/gone200": BAD_BODY,
    "/html": "<html><body>maintenance</body></html>\n",
    "/short": MB_HEADER + GOOD_SHA256.splitlines(True)[3],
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
            log.write(self.path.replace(EXPECTED_KEY, "<KEY>") + "\n")
        parts = self.path.split("/")
        if len(parts) == 7 and parts[0] == "" and parts[2:5] == ["v2", "files", "exports"]:
            body = EXPORTS.get((parts[1], parts[6]))
            if parts[5] != EXPECTED_KEY:
                self._send(401, '{"status":401,"message":"Invalid auth token"}')
            elif body is None:
                self._send(404, '{"status":404,"message":"page not found"}')
            else:
                self._send(200, body)
        elif self.path == "/urlhaus/v1/payloads/recent/":
            if self.headers.get("Auth-Key") == EXPECTED_KEY:
                self._send(200, PAYLOADS)
            else:
                self._send(403, '{"query_status": "unknown_auth_key"}')
        elif self.path == "/gone":
            self._send(410, BAD_BODY)
        elif self.path == "/auth/redirect":
            # A redirect on an authenticated request must not be followed.
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{PORT}/redirect-target")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path in ("/auth/urls-stall", "/auth/urls-trunc"):
            # Announce the whole body, send only the first part. "stall" then goes
            # silent (the client must give up on its own); "trunc" closes the connection.
            if self.headers.get("Auth-Key") != EXPECTED_KEY:
                self._send(403, "forbidden\n")
                return
            data = URLS.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data[: len(data) // 2])
            self.wfile.flush()
            if self.path.endswith("stall"):
                time.sleep(8)
            self.close_connection = True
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
        data = body if isinstance(body, bytes) else body.encode()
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
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    srv.serve_forever()
