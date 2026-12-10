#!/usr/bin/env python3
"""ANPU benchmark fixture: deliberately vulnerable local target.

Serves a small set of PLANTED signals for `anpu bench` ground-truth
measurement. stdlib only, no dependencies.

Signals planted (see ground-truth.yml for the machine-readable list):
  /search?q=      reflected input, unescaped, in element content
  /xss-attr?q=    reflected input, unescaped, in a double-quoted
                  HTML attribute value (<input value="...">)
  /xss-js?q=      reflected input, unescaped, in a double-quoted
                  JavaScript string in a <script> block
  /xss-url?q=     reflected input, unescaped, in an href attribute
  /go?url=        302 redirect to the supplied absolute URL
  /go-backslash?target=
                  302 redirect reflecting the value raw into Location
  /go-encoded?next=
                  302 redirect after decoding the value twice
                  (framework parse_qs + one manual unquote)
  /go-allowlist?dest=
                  302 redirect behind a flawed own-host authority check
  /.env            fake secrets with KEY= assignments
  /backup.zip     generated-in-memory ZIP archive
  /               no security headers + links exposing the vectors above

The reflected-XSS variants behave like a plausible vulnerable app:
the query value is URL-decoded exactly once (parse_qs) and then
reflected raw in its context. They do NOT HTML-entity-decode input,
so the scanner's encoded control (e.g. value "...&quot;&gt;...")
reflects as inert entity text and cannot produce the raw payload,
while a double-encoded value reflects as literal %XX text. Both
controls therefore control on this fixture without special-casing.

Everything else is a short 404 (including the scanner's own control
paths). All fixture secrets are fake by construction.
"""
import io
import json
import os
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

# Optional access logging (head-to-head harness only): when
# BENCH_ACCESS_LOG is set to a path, append one JSON line per request
# {ts, method, path} to that file, flushed per request. Unset (the
# docker-compose / bench-gate default) means zero behavior change:
# responses are identical and no file is touched.
ACCESS_LOG_PATH = os.environ.get("BENCH_ACCESS_LOG") or None
_ACCESS_LOG_LOCK = threading.Lock()

FAKE_ENV = (
    "# FAKE fixture secrets for ANPU benchmark calibration.\n"
    "# Not real credentials. Safe to commit.\n"
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7FAKEKEY12\n"
    "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY12\n"
    "DATABASE_URL=postgres://bench:bench-fake-pw@localhost:5432/benchdb\n"
    "STRIPE_SECRET_KEY=sk_test_FAKEKEY000000000000000000\n"
)


def make_backup_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", "ANPU benchmark fixture backup. Fake content.\n")
        zf.writestr("config/app.conf", "debug=true # fake fixture config\n")
    return buf.getvalue()


BACKUP_ZIP = make_backup_zip()

INDEX = """<!doctype html>
<html><head><title>ANPU bench fixture</title></head>
<body>
<h1>ANPU benchmark fixture</h1>
<p>Deliberately vulnerable local target for ground-truth measurement.</p>
<ul>
<li><a href="/search?q=anpu">search</a></li>
<li><a href="/xss-attr?q=anpu">attr reflection</a></li>
<li><a href="/xss-js?q=anpu">js-string reflection</a></li>
<li><a href="/xss-url?q=anpu">url reflection</a></li>
<li><a href="/go?url=https://example.com/">redirect</a></li>
<li><a href="/go-backslash?target=https://example.com/">backslash redirect</a></li>
<li><a href="/go-encoded?next=https://example.com/">encoded redirect</a></li>
<li><a href="/go-allowlist?dest=https://example.com/">allowlist redirect</a></li>
<li><a href="/backup.zip">backup</a></li>
</ul>
<form action="/search" method="get"><input name="q" value=""><input type="submit"></form>
<form action="/comment" method="post"><input name="author" value=""><input type="submit" value="comment"></form>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "BenchFixture/1.0"

    def log_message(self, *args):  # keep bench output clean
        pass

    def log_request(self, code="-", size="-"):
        # Called once per response via send_response()/send_error(), so
        # this also covers methods with no do_* handler (501s) without
        # adding handlers or changing any response. log_message is a
        # no-op above, so stdout stays clean exactly as before.
        if ACCESS_LOG_PATH:
            try:
                # Built inside the try with getattr defaults: for early
                # parse errors (bad request line/version, >64K line)
                # self.path/self.command may not exist yet, and logging
                # must never break the error response being sent.
                entry = {
                    "ts": time.time(),
                    "method": getattr(self, "command", "?"),
                    "path": getattr(self, "path", "?"),
                }
                with _ACCESS_LOG_LOCK:
                    with open(ACCESS_LOG_PATH, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry) + "\n")
                        fh.flush()
            except Exception:
                # Access logging must never break fixture responses.
                pass

    def _send(self, code, body: bytes, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query)
        if path == "/":
            self._send(200, INDEX.encode())
        elif path == "/search":
            q = qs.get("q", [""])[0]
            # Deliberate reflection, unescaped, in element content.
            body = ("<!doctype html><html><head><title>search</title></head>"
                    f"<body><p>You searched for: {q}</p></body></html>")
            self._send(200, body.encode())
        elif path == "/xss-attr":
            q = qs.get("q", [""])[0]
            # Deliberate reflection, unescaped, in a double-quoted
            # attribute value: a `"` in q breaks out of the attribute.
            body = ("<!doctype html><html><head><title>attr</title></head>"
                    f'<body><form action="/xss-attr" method="get">'
                    f'<input name="q" value="{q}">'
                    f'<input type="submit"></form></body></html>')
            self._send(200, body.encode())
        elif path == "/xss-js":
            q = qs.get("q", [""])[0]
            # Deliberate reflection, unescaped, in a double-quoted JS
            # string inside a script block: `"` or </script> in q
            # breaks out of the string / block.
            body = ("<!doctype html><html><head><title>js</title></head>"
                    f'<body><script>var q = "{q}";</script></body></html>')
            self._send(200, body.encode())
        elif path == "/xss-url":
            q = qs.get("q", [""])[0]
            # Deliberate reflection, unescaped, in an href attribute:
            # javascript:/data: schemes in q become the link target.
            body = ("<!doctype html><html><head><title>url</title></head>"
                    f'<body><a href="{q}">link</a></body></html>')
            self._send(200, body.encode())
        elif path == "/go":
            dest = qs.get("url", [""])[0]
            # Deliberate open redirect to any absolute http(s) URL.
            if dest.startswith(("http://", "https://", "//")):
                raw = dest.encode()
                self.send_response(302)
                self.send_header("Location", dest)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self._send(400, b"missing or relative url parameter")
        elif path == "/go-backslash":
            dest = qs.get("target", [""])[0]
            # Deliberate open redirect: the value is reflected RAW
            # into Location. This endpoint does not normalize
            # backslashes (or anything else) — browser-equivalent
            # normalization is the client's job, exactly as in a
            # browser resolving \\\\host or /\\host against an
            # http base to the sentinel host.
            if dest:
                raw = dest.encode()
                self.send_response(302)
                self.send_header("Location", dest)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self._send(400, b"missing target parameter")
        elif path == "/go-encoded":
            dest = qs.get("next", [""])[0]
            # Deliberate double-decoding open redirect: parse_qs
            # decoded the transport encoding once (above), and this
            # handler decodes the value a SECOND time before placing
            # it in Location — the classic double-decode sink. A
            # double-encoded scheme-relative value therefore becomes
            # //host here, while the scanner's double-encoded control
            # (a third encoding layer) stays an encoded relative
            # path and correctly does not redirect off-site.
            decoded = unquote(dest)
            if decoded.startswith(("http://", "https://", "//")):
                raw = decoded.encode()
                self.send_response(302)
                self.send_header("Location", decoded)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self._send(400, b"missing or relative next parameter")
        elif path == "/go-allowlist":
            dest = qs.get("dest", [""])[0]
            # Deliberate open redirect behind ONE flawed check a real
            # app might write: extract the authority substring (the
            # text after "://" — or after a leading "//" — up to the
            # first "/") and allow the redirect verbatim iff that
            # substring CONTAINS the app's own host (127.0.0.1 is
            # this fixture's host). Substring containment is the
            # flaw: "127.0.0.1@<sentinel>" contains the own host yet
            # a correct URL parser takes the host after the last
            # '@' — the sentinel. Everything else redirects to "/".
            authority = ""
            if "://" in dest:
                authority = dest.split("://", 1)[1].split("/", 1)[0]
            elif dest.startswith("//"):
                authority = dest[2:].split("/", 1)[0]
            if "127.0.0.1" in authority:
                loc = dest
            else:
                loc = "/"
            raw = loc.encode()
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif path == "/.env":
            self._send(200, FAKE_ENV.encode(), "text/plain; charset=utf-8")
        elif path == "/backup.zip":
            self._send(200, BACKUP_ZIP, "application/zip")
        else:
            self._send(404, b"not found: " + path.encode()[:64])

    do_HEAD = do_GET

    def do_POST(self):
        # Fixture accepts the comment form so crawlers register a form
        # endpoint (application-like surface). Nothing is stored.
        u = urlparse(self.path)
        if u.path == "/comment":
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(min(length, 65536))
            self._send(200, b"noted (fixture stores nothing)")
        else:
            self._send(404, b"not found")


if __name__ == "__main__":
    port = int(os.environ.get("BENCH_PORT", sys.argv[1] if len(sys.argv) > 1 else "8901"))
    # Loopback by default (direct host runs stay local-only). Inside
    # Docker the server must bind 0.0.0.0: port-forwarded connections
    # arrive via the container's eth0, not its loopback, so a loopback
    # bind refuses them. Compose sets BENCH_HOST=0.0.0.0 and publishes
    # the port on host loopback only, keeping the same guarantee.
    host = os.environ.get("BENCH_HOST", "127.0.0.1")
    # Deep listen queue: ANPU scans burst dozens of parallel requests
    # (parallel stage groups); the stdlib default backlog of 5 drops
    # connections under burst, which surfaces as flaky missing
    # findings. 128 absorbs the burst on any loopback interface.
    ThreadingHTTPServer.request_queue_size = 128
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"bench fixture on {host}:{port}", flush=True)
    srv.serve_forever()
