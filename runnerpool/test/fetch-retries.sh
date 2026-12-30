#!/usr/bin/env bash
#
# fetch-retries.sh — run as root inside the runner's fetch stage (functional.sh
# pipes it in): the apt retry configuration apt-snapshot.sh wrote, and
# fetch-verified.sh's curl, each survive a URL that answers 503 four times
# before it answers 200. Four failures is one more than apt's default of 3
# retries, which is what failed the 2026-12-30 publish
# (geekdojo/geekdojo-brain#1222), and one more than the curl --retry 3 this
# replaced. The server is a local HTTPS stub on 127.0.0.1, so nothing here
# depends on an upstream failing, or answering.
#
# It also checks apt's view of the configuration (apt-config dump), so a
# stage that stops calling apt-snapshot.sh, or a config apt cannot parse,
# fails here.
set -euo pipefail

fails=0
fail() { echo "::error::fetch-retries: $*" >&2; fails=$((fails + 1)); }
pass() { echo "fetch-retries: ok: $*"; }

dump="$(apt-config dump)"
for want in 'Acquire::Retries "10";' 'Acquire::Retries::Delay::Maximum "30";' \
	'Acquire::http::Timeout "30";' 'Acquire::https::Timeout "30";'; do
	if grep -qxF -- "$want" <<<"$dump"; then pass "apt-config: $want"; else fail "apt-config dump lacks $want"; fi
done

t="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$t/key.pem" -out "$t/cert.pem" -days 1 \
	-subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 2>/dev/null
cat >"$t/stub.py" <<'PY'
# GET /flaky/NAME: 503 for the first 4 requests per NAME, then 200 "payload".
# GET /hits/NAME: how many /flaky/NAME requests arrived.
import http.server, ssl, sys, threading
hits, lock = {}, threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        kind, _, name = self.path.lstrip("/").partition("/")
        with lock:
            if kind == "flaky":
                hits[name] = hits.get(name, 0) + 1
            n = hits.get(name, 0)
        if kind == "hits":
            code, body = 200, str(n).encode()
        elif kind == "flaky" and n > 4:
            code, body = 200, b"payload\n"
        else:
            code, body = 503, b"unavailable\n"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
PY
coproc STUB { python3 "$t/stub.py" "$t/cert.pem" "$t/key.pem"; }
read -r port <&"${STUB[0]}"
base="https://127.0.0.1:$port"
hits() { curl --silent --cacert "$t/cert.pem" "$base/hits/$1"; }
sha="$(printf 'payload\n' | sha256sum)"
sha="${sha%% *}"

# apt: apt-helper fetches through the same acquire code, and the same
# configuration, as apt-get install.
if /usr/lib/apt/apt-helper -o Acquire::https::CaInfo="$t/cert.pem" -o APT::Sandbox::User=root \
	download-file "$base/flaky/apt" "$t/apt.out" "SHA256:$sha" >"$t/apt.log" 2>&1 &&
	[ "$(hits apt)" = 5 ]; then
	pass "apt fetches a file after four 503s (5 requests)"
else
	fail "apt did not survive four 503s ($(hits apt) requests): $(tail -5 "$t/apt.log")"
fi

# curl, through fetch-verified.sh itself, with its sha256 check.
if CURL_CA_BUNDLE="$t/cert.pem" TARGETARCH=test /usr/local/bin/get "$base/flaky/curl" "$sha" "$t/curl.out" \
	>"$t/curl.log" 2>&1 && [ "$(hits curl)" = 5 ]; then
	pass "fetch-verified.sh fetches and verifies a file after four 503s (5 requests)"
else
	fail "fetch-verified.sh did not survive four 503s ($(hits curl) requests): $(tail -5 "$t/curl.log")"
fi

kill "$STUB_PID" 2>/dev/null || true
rm -rf -- "$t"
[ "$fails" -eq 0 ]
