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
  /xss-event-handler?q=
                  reflected input, unescaped, in a JS string in a
                  global event-handler attribute
  /xss-double-escape?q=
                  reflected input, unescaped, in a JS string in
                  double-escaped <script> content
  /ssti-brace?q=  evaluates {{a*b}} integer multiplication in q
                  server-side (brace family only; ${...} raw)
  /ssti-dollar?q= evaluates ${a*b} integer multiplication in q
                  server-side (dollar family only; {{...}} raw)
  /crlf?q=        reflected raw in body; CRLF-separated lines matching
                  ^X-ANPU-[A-Za-z0-9-]+: [token]$ are emitted as
                  response headers (strictly validated, nothing else)
  /go?url=        302 redirect to the supplied absolute URL
  /go-backslash?target=
                  302 redirect reflecting the value raw into Location
  /go-encoded?next=
                  302 redirect after decoding the value twice
                  (framework parse_qs + one manual unquote)
  /go-allowlist?dest=
                  302 redirect behind a flawed own-host authority check
  /.env            fake secrets with KEY= assignments
  /.env.local      fake secrets with KEY= assignments
  /.env.production fake secrets with KEY= assignments
  /web.config      fake IIS XML config (connectionStrings/appSettings)
  /docker-compose.yml
                   fake compose YAML (services/image/environment/ports)
  /.aws/credentials
                   fake AWS-style credentials INI ([default] + keys)
  /.git/HEAD       fake git HEAD (ref: refs/heads/main)
  /.git/config     fake git config ([core] + [remote "origin"] url=)
  /web.config.bak  fake IIS XML config backup (appSettings)
  /config.php.bak  fake PHP config backup (define DB_* constants)
  /backup.zip     generated-in-memory ZIP archive
  /backup.tar     generated-in-memory USTAR tar archive
  /backup.tgz     generated-in-memory tar.gz archive (mtime=0)
  /backup.7z      minimal 7z signature-header bytes (magic-only family)
  /backup.rar     minimal RAR5 signature bytes (magic-only family)
  /backup.gz      generated single-file gzip of fake PHP/config text
  /dump.sql       fake SQL dump text (dump header + CREATE + INSERT)
  /db.sql.gz      generated gzip of the fake SQL dump text
  /index.php.bak  fake PHP source backup (define + credential name)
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

The exposed-config paths above are deliberately NOT linked from the
homepage (exactly like the pre-existing /.env): the exposedconfig /
exposedgit / dirs engines discover them from their probe lists, so
no crawler link is needed and none is planted. The new backup-family
paths (2026-12-10) are likewise unlinked (only the pre-existing
/backup.zip is linked): the backup engine discovers them from its
root probe list.
"""
import gzip
import io
import json
import os
import re
import sys
import tarfile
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

# Exposed-config/secrets family (2026-12-10). Every value below is an
# OBVIOUSLY FAKE canary, labelled as such here; none is a real or
# real-looking random credential. The AKIA-style id matches the AWS
# id shape (AKIA + 16 chars) only so scanner-side pattern realism is
# exercised; its suffix literally reads ANPUFIXTURECANAR.
FAKE_ENV_LOCAL = (
    "# FAKE fixture secrets for ANPU benchmark calibration.\n"
    "# Not real credentials. Safe to commit.\n"
    "APP_NAME=anpu-bench-fixture\n"
    "ANPU_FIXTURE_CANARY_API_KEY=ANPU_FIXTURE_CANARY_APIKEYVALUE0001\n"
    "DATABASE_URL=postgres://bench:ANPU_FIXTURE_CANARY_PW@localhost:5432/benchdb\n"
)

FAKE_ENV_PRODUCTION = (
    "# FAKE fixture secrets for ANPU benchmark calibration.\n"
    "# Not real credentials. Safe to commit.\n"
    "NODE_ENV=production\n"
    "ANPU_FIXTURE_CANARY_SECRET=ANPU_FIXTURE_CANARY_SECRETVALUE0001\n"
    "REDIS_URL=redis://bench:ANPU_FIXTURE_CANARY_PW@localhost:6379/0\n"
)

FAKE_WEB_CONFIG = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    "<!-- FAKE fixture IIS configuration. Not real credentials. -->\n"
    "<configuration>\n"
    "  <connectionStrings>\n"
    '    <add name="Default" connectionString="Server=localhost;Database=bench;'
    'User Id=bench;Password=ANPU_FIXTURE_CANARY_PW;" />\n'
    "  </connectionStrings>\n"
    "  <appSettings>\n"
    '    <add key="ANPU_FIXTURE_CANARY_API_KEY" value="ANPU_FIXTURE_CANARY_VALUE" />\n'
    "  </appSettings>\n"
    "  <system.web>\n"
    '    <compilation debug="true" />\n'
    "  </system.web>\n"
    "</configuration>\n"
)

FAKE_WEB_CONFIG_BAK = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    "<!-- FAKE fixture IIS configuration backup. Not real credentials. -->\n"
    "<configuration>\n"
    "  <appSettings>\n"
    '    <add key="ANPU_FIXTURE_CANARY_API_KEY" value="ANPU_FIXTURE_CANARY_VALUE" />\n'
    "  </appSettings>\n"
    "</configuration>\n"
)

FAKE_COMPOSE = (
    "# FAKE fixture compose file. Not real credentials.\n"
    'version: "3.8"\n'
    "services:\n"
    "  app:\n"
    "    image: nginx:1.27-anpu-fixture\n"
    "    build: .\n"
    "    environment:\n"
    "      - ANPU_FIXTURE_CANARY_API_KEY=ANPU_FIXTURE_CANARY_VALUE\n"
    "    ports:\n"
    '      - "8080:80"\n'
)

FAKE_AWS_CREDENTIALS = (
    "# FAKE fixture AWS-style credentials. Not real credentials.\n"
    "[default]\n"
    "aws_access_key_id = AKIAANPUFIXTURECANAR\n"
    "aws_secret_access_key = ANPUFIXTURECANARYSECRETVALUE0000000000\n"
)

FAKE_GIT_HEAD = "ref: refs/heads/main\n"

FAKE_GIT_CONFIG = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    '[remote "origin"]\n'
    "\turl = https://ANPU_FIXTURE_CANARY_TOKEN@example.invalid/bench.git\n"
    "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
    '[branch "main"]\n'
    "\tremote = origin\n"
    "\tmerge = refs/heads/main\n"
)

FAKE_PHP_CONFIG_BAK = (
    "<?php\n"
    "// FAKE fixture PHP config backup. Not real credentials.\n"
    "define('DB_HOST', 'localhost');\n"
    "define('DB_NAME', 'benchdb');\n"
    "define('DB_USER', 'bench');\n"
    "define('DB_PASSWORD', 'ANPU_FIXTURE_CANARY_PW');\n"
    "$app_secret = 'ANPU_FIXTURE_CANARY_SECRET';\n"
)


def make_backup_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", "ANPU benchmark fixture backup. Fake content.\n")
        zf.writestr("config/app.conf", "debug=true # fake fixture config\n")
    return buf.getvalue()


BACKUP_ZIP = make_backup_zip()


# Backup/exposure families (2026-12-10). All archives are constructed
# deterministically in memory at startup from FAKE canary contents only —
# no real data, and (scanner side) no extraction to disk ever happens.
# Entry names mirror /backup.zip (README.txt + config/app.conf).
def make_backup_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in (
            ("README.txt", b"ANPU benchmark fixture backup. Fake content.\n"),
            ("config/app.conf", b"debug=true # fake fixture config\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


BACKUP_TAR = make_backup_tar()
# Deterministic gzip (mtime=0) around the same tar bytes.
BACKUP_TGZ = gzip.compress(BACKUP_TAR, compresslevel=6, mtime=0)

# Magic-only families: there is no stdlib 7z/rar parser, and the scanner's
# confirmation for these families is exact signature magic + size sanity
# by design. The fixtures therefore carry the real format signature header
# bytes (7z: 6-byte signature + 2-byte version; RAR5: 8-byte signature)
# padded to 512 bytes — an honest minimal header, not a fabricated archive
# listing. No entry contents exist in these bytes.
BACKUP_7Z = bytes.fromhex("377abcaf271c0004") + bytes(512 - 8)
BACKUP_RAR = bytes.fromhex("526172211a070100") + bytes(512 - 8)

FAKE_GZ_TEXT = (
    "<?php\n"
    "// FAKE fixture single-file gzip backup. Not real credentials.\n"
    "define('DB_PASSWORD', 'ANPU_FIXTURE_CANARY_PW');\n"
    "ANPU_FIXTURE_CANARY_API_KEY=ANPU_FIXTURE_CANARY_VALUE\n"
)
BACKUP_GZ = gzip.compress(FAKE_GZ_TEXT.encode(), compresslevel=6, mtime=0)

FAKE_SQL_DUMP = (
    "-- MySQL dump 10.13\n"
    "-- FAKE fixture SQL dump. Not real data.\n"
    "-- Host: localhost\n"
    "CREATE TABLE users (id INT PRIMARY KEY, pw VARCHAR(255));\n"
    "INSERT INTO users VALUES (1, 'ANPU_FIXTURE_CANARY_HASH');\n"
    "INSERT INTO users VALUES (2, 'ANPU_FIXTURE_CANARY_HASH2');\n"
)
BACKUP_SQL_GZ = gzip.compress(FAKE_SQL_DUMP.encode(), compresslevel=6, mtime=0)

FAKE_INDEX_PHP_BAK = (
    "<?php\n"
    "// FAKE fixture PHP source backup. Not real credentials.\n"
    "define('APP_ENV', 'fixture');\n"
    "$api_key = 'ANPU_FIXTURE_CANARY_VALUE';\n"
)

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
<li><a href="/xss-event-handler?q=anpu">event-handler js-string reflection</a></li>
<li><a href="/xss-double-escape?q=anpu">double-escaped script js-string reflection</a></li>
<li><a href="/ssti-brace?q=anpu">ssti brace evaluation</a></li>
<li><a href="/ssti-dollar?q=anpu">ssti dollar evaluation</a></li>
<li><a href="/crlf?q=anpu">crlf header split</a></li>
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


# SSTI mini-evaluator (fixture safety: integer multiplication ONLY —
# it cannot evaluate arbitrary code, access files, or introspect
# anything). Each planted endpoint enables exactly one syntax
# family, like a real single-family template engine: the other
# family's expressions reflect raw.
SSTI_BRACE_RE = re.compile(r"\{\{(\d+)\*(\d+)\}\}")
SSTI_DOLLAR_RE = re.compile(r"\$\{(\d+)\*(\d+)\}")


# CRLF header-split fixture (fixture safety: ONLY lines matching
# ^X-ANPU-[A-Za-z0-9-]+: [A-Za-z0-9-]+$ become response headers —
# name and value charsets are validated strictly, so no arbitrary
# header injection (no Set-Cookie/Location/etc.) and no CR/LF can
# reach an emitted header beyond the validated tokens).
CRLF_HEADER_RE = re.compile(r"^(X-ANPU-[A-Za-z0-9-]+): ([A-Za-z0-9-]+)$")


def eval_ssti(value, brace=False, dollar=False):
    def _product(match):
        return str(int(match.group(1)) * int(match.group(2)))

    if brace:
        value = SSTI_BRACE_RE.sub(_product, value)
    if dollar:
        value = SSTI_DOLLAR_RE.sub(_product, value)
    return value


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
        elif path == "/xss-event-handler":
            q = qs.get("q", [""])[0]
            # Deliberate reflection, unescaped, in a JS string inside
            # a global event-handler attribute: onclick on a button
            # (a normally dispatching element; not an svg-scoped
            # handler), and a `'` in q breaks out of the JS string.
            body = ("<!doctype html><html><head><title>event-handler</title></head>"
                    f"<body><button onclick=\"show('{q}')\">x</button></body></html>")
            self._send(200, body.encode())
        elif path == "/xss-double-escape":
            q = qs.get("q", [""])[0]
            # Deliberate reflection, unescaped, in a JS string in
            # double-escaped script content: still double-escaped
            # at q, on the line after the <!-- comment opener, so
            # a `"` in q breaks out of the JS string.
            body = ("<!doctype html><html><head><title>double-escape</title></head>"
                    f'<body><script><!--<script>\nvar q="{q}";</script></script></body></html>')
            self._send(200, body.encode())
        elif path == "/ssti-brace":
            q = qs.get("q", [""])[0]
            # Deliberate SSTI (brace family): {{a*b}} in q is
            # evaluated server-side (integer multiplication only);
            # ${a*b} reflects raw, like a Jinja/Twig-style engine
            # that has no dollar syntax.
            rendered = eval_ssti(q, brace=True)
            body = ("<!doctype html><html><head><title>ssti-brace</title></head>"
                    f"<body><p>Result: {rendered}</p></body></html>")
            self._send(200, body.encode())
        elif path == "/ssti-dollar":
            q = qs.get("q", [""])[0]
            # Deliberate SSTI (dollar family): ${a*b} in q is
            # evaluated server-side (integer multiplication only);
            # {{a*b}} reflects raw, like a Mako/FreeMarker-style
            # engine that has no brace syntax.
            rendered = eval_ssti(q, dollar=True)
            body = ("<!doctype html><html><head><title>ssti-dollar</title></head>"
                    f"<body><p>Result: {rendered}</p></body></html>")
            self._send(200, body.encode())
        elif path == "/crlf":
            q = qs.get("q", [""])[0]
            # Deliberate CRLF/header injection: q is reflected raw
            # in the body, and CRLF-separated lines in the decoded
            # q matching the strict X-ANPU pattern are emitted as
            # response headers (the classic reflected-into-header
            # sink, narrowed to the validated token pattern above).
            # Everything else is ignored — no other header can be
            # injected through this endpoint.
            body = ("<!doctype html><html><head><title>crlf</title></head>"
                    f"<body><p>You submitted: {q}</p></body></html>").encode()
            self.send_response(200)
            for line in q.splitlines():
                m = CRLF_HEADER_RE.match(line)
                if m:
                    self.send_header(m.group(1), m.group(2))
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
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
        elif path == "/.env.local":
            self._send(200, FAKE_ENV_LOCAL.encode(), "text/plain; charset=utf-8")
        elif path == "/.env.production":
            self._send(200, FAKE_ENV_PRODUCTION.encode(), "text/plain; charset=utf-8")
        elif path == "/web.config":
            self._send(200, FAKE_WEB_CONFIG.encode(), "text/plain; charset=utf-8")
        elif path == "/docker-compose.yml":
            self._send(200, FAKE_COMPOSE.encode(), "text/plain; charset=utf-8")
        elif path == "/.aws/credentials":
            self._send(200, FAKE_AWS_CREDENTIALS.encode(), "text/plain; charset=utf-8")
        elif path == "/.git/HEAD":
            self._send(200, FAKE_GIT_HEAD.encode(), "text/plain; charset=utf-8")
        elif path == "/.git/config":
            self._send(200, FAKE_GIT_CONFIG.encode(), "text/plain; charset=utf-8")
        elif path == "/web.config.bak":
            self._send(200, FAKE_WEB_CONFIG_BAK.encode(), "text/plain; charset=utf-8")
        elif path == "/config.php.bak":
            self._send(200, FAKE_PHP_CONFIG_BAK.encode(), "text/plain; charset=utf-8")
        elif path == "/backup.zip":
            self._send(200, BACKUP_ZIP, "application/zip")
        elif path == "/backup.tar":
            self._send(200, BACKUP_TAR, "application/x-tar")
        elif path == "/backup.tgz":
            self._send(200, BACKUP_TGZ, "application/gzip")
        elif path == "/backup.7z":
            self._send(200, BACKUP_7Z, "application/x-7z-compressed")
        elif path == "/backup.rar":
            self._send(200, BACKUP_RAR, "application/vnd.rar")
        elif path == "/backup.gz":
            self._send(200, BACKUP_GZ, "application/gzip")
        elif path == "/dump.sql":
            self._send(200, FAKE_SQL_DUMP.encode(), "text/plain; charset=utf-8")
        elif path == "/db.sql.gz":
            self._send(200, BACKUP_SQL_GZ, "application/gzip")
        elif path == "/index.php.bak":
            self._send(200, FAKE_INDEX_PHP_BAK.encode(), "text/plain; charset=utf-8")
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
