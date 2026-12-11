# Benchmark fixture

Deliberately vulnerable local target for `anpu bench` ground truth
(see [`ground-truth.yml`](ground-truth.yml) for the machine-readable
signal list and [`../../docs/benchmark.md`](../../docs/benchmark.md)
for published results).

## Run it

With Docker (same image CI uses):

```sh
docker compose -f tests/bench/docker-compose.yml up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8901/
```

Without Docker (identical server, identical signals):

```sh
python tests/bench/server.py 8901
```

Then:

```sh
go run ./cmd/anpu bench --target http://127.0.0.1:8901
```

Tear down with `docker compose -f tests/bench/docker-compose.yml down`.
The fixture binds loopback only and serves fake secrets (`server.py`
`FAKE_ENV`) — safe to run anywhere, nothing leaves the machine.
(Direct `python server.py` runs bind `127.0.0.1`; under compose the
container listens on `0.0.0.0` while the port is published on host
loopback only — Docker forwards host ports via container eth0, so a
loopback bind inside the container would refuse them.)

## What's planted

| Path | Signal | Expected detector |
| ---- | ------ | ----------------- |
| `/` (no security headers) | `weak-headers` | headers posture (`safe` + `advanced`) |
| `/.env` (fake `KEY=` secrets) | `exposed-env` | exposedconfig (`advanced`) |
| `/.env.local` (fake `KEY=` secrets) | `exposed-env-local` | exposedconfig confirmed (`advanced`) |
| `/.env.production` (fake `KEY=` secrets) | `exposed-env-production` | exposedconfig confirmed (`advanced`) |
| `/web.config` (fake IIS XML config) | `exposed-web-config` | exposedconfig confirmed (`advanced`) |
| `/docker-compose.yml` (fake compose YAML) | `exposed-compose` | exposedconfig confirmed (`advanced`) |
| `/.aws/credentials` (fake AWS-style INI) | `exposed-cloud-creds` | exposedconfig confirmed (`advanced`) |
| `/.git/HEAD` + `/.git/config` (fake git markers) | `exposed-git` | exposedgit confirmed (`advanced`) |
| `/web.config.bak` (fake IIS XML backup) | `exposed-config-bak` | exposedconfig confirmed (`advanced`) |
| `/config.php.bak` (fake PHP config backup) | `exposed-php-config-bak` | exposedconfig confirmed (`advanced`) |
| `/backup.zip` (generated ZIP) | `backup-zip` | backup scanner (`advanced`) |
| `/backup.tar` (generated USTAR tar) | `backup-tar` | backup scanner confirmed (`advanced`) |
| `/backup.tgz` (generated tar.gz) | `backup-tgz` | backup scanner confirmed (`advanced`) |
| `/backup.7z` (7z signature bytes, magic-only) | `backup-7z` | backup scanner confirmed (`advanced`) |
| `/backup.rar` (RAR5 signature bytes, magic-only) | `backup-rar` | backup scanner confirmed (`advanced`) |
| `/dump.sql` (fake SQL dump) | `backup-sql` | backup scanner confirmed (`advanced`) |
| `/index.php.bak` (fake PHP source backup) | `backup-suffix` | backup scanner confirmed (`advanced`) |
| `/search?q=` (raw reflection) | `reflected-xss` | dalfox / active XSS (`advanced`) |
| `/xss-attr?q=` (attribute reflection) | `reflected-xss-attr` | dalfox embedded corroborated XSS (`advanced`) |
| `/xss-js?q=` (JS-string reflection) | `reflected-xss-js` | dalfox embedded corroborated XSS (`advanced`) |
| `/xss-url?q=` (href reflection) | `reflected-xss-url` | dalfox embedded corroborated XSS (`advanced`) |
| `/go?url=` (302 to absolute URL) | `open-redirect` | redirectpack / active redirect (`advanced`) |
| `/go-backslash?target=` (raw Location reflection) | `open-redirect-backslash` | redirectpack corroborated (`advanced`) |
| `/go-encoded?next=` (double-decode redirect) | `open-redirect-encoding` | redirectpack corroborated (`advanced`) |
| `/go-allowlist?dest=` (flawed own-host authority check) | `open-redirect-allowlist` | redirectpack corroborated (`advanced`) |

The homepage links every parameterized vector and carries a GET
search form plus a POST comment form, so crawlers discover the
parameters without any special configuration. The exposed-config
paths (including the original `/.env`) are deliberately not linked:
the exposure engines discover them from their probe lists. The new
backup-family paths are likewise unlinked (only `/backup.zip` is
linked, as before): the backup engine discovers them from its root
probe list. `/backup.gz` (single-file gzip) and `/db.sql.gz` are also
served and probed but carry no dedicated signal in this batch; all
archive bytes are generated in memory at startup from fake canary
contents (see `server.py`).

## Design rules for changes

1. **Calibrate before claiming.** Any new signal must be verified with
   real `safe` + `advanced` scans before it lands in `ground-truth.yml`
   with `hit`. A planted signal ANPU cannot detect is a `miss` with a
   rationale — never silently dropped from the file.
2. **Fake data only.** No real credentials, keys, or PII anywhere in
   the fixture. Ever.
3. **Loopback only.** The server binds `127.0.0.1`; compose publishes
   the port on loopback. The harness refuses to auto-allow non-loopback
   targets.
