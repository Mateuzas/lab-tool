#!/usr/bin/env bash
# Proves the Bug bounty scope guard (BE-5, ADR 005, CONTRACTS §3, §5, §6) without any real host.
#
#   tests/bounty-guard-test.sh            builds kali-lab:guard-test from container/ and runs
#   BOUNTY_TEST_NO_BUILD=1 tests/...      reuse the image already built
#
# Everything is local and thrown away afterwards: two --internal Docker networks (203.0.113.0/24
# and 10.99.0.0/24: no route to the internet), a target container with HTTP + HTTPS echo servers
# (tests/bounty-guard-target.py, certificate from a throwaway test CA), fake *.test hostnames in the
# guard container's /etc/hosts, fake program profiles in a temporary workspace. The guard container
# is started with host/bounty guard start under another name and port, so kali-bounty, kali-lab
# and 127.0.0.1:8081 are never touched. The egress-IP lookup is stubbed to the target.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT=$PWD

IMAGE=${BOUNTY_TEST_IMAGE:-kali-lab:guard-test}
C=kali-bounty-test
T=kali-bounty-test-target
RB=kali-bounty-test-rebind
NET=kali-bounty-testnet
NETI=kali-bounty-testnet-int
PORT=18081
# Docker Desktop (macOS) maps bind-mount ownership to the Mac user, so the workspace this script
# writes and hunter (uid 1000 in the image) writes look like one owner. Docker on Linux keeps real
# uids: the suite only works there when it runs as uid 1000 (CI does: .github/workflows/ci.yml).
if [ "$(uname -s)" = Linux ] && [ "$(id -u)" != 1000 ]; then
  echo "on Linux run this as uid 1000 (the image's hunter), not uid $(id -u): hunter must own the bind-mounted workspace" >&2
  exit 2
fi
mkdir -p "$ROOT/workspace"
WS=$(mktemp -d "$ROOT/workspace/.guard-test.XXXXXX")
VOL=kali-bounty-test-guard
VAR=/var/lib/bounty-guard
export BOUNTY_CONTAINER=$C BOUNTY_LAB_CONTAINER=kali-lab-guard-test-none BOUNTY_IMAGE=$IMAGE \
       BOUNTY_GUARD_PORT=$PORT BOUNTY_WORKSPACE=$WS BOUNTY_GUARD_VOLUME=$VOL BOUNTY_HOME_VOLUME=$VOL-home

fail=0
check() { if [ "$1" = ok ]; then echo "  PASS: $2"; else echo "  FAIL: $2"; fail=1; fi; }
expect() { if [ "$1" = "$2" ]; then check ok "$3"; else check bad "$3 (got '$1', want '$2')"; fi; }

cleanup() {
  docker rm -f "$C" "$T" "$RB" >/dev/null 2>&1
  docker network rm "$NET" "$NETI" >/dev/null 2>&1
  docker volume rm "$VOL" "$VOL-home" >/dev/null 2>&1
  rm -rf "$WS"
}
[ -n "${BOUNTY_TEST_KEEP:-}" ] || trap cleanup EXIT
cleanup_quiet() { docker rm -f "$C" "$T" "$RB" >/dev/null 2>&1; docker network rm "$NET" "$NETI" >/dev/null 2>&1; docker volume rm "$VOL" "$VOL-home" >/dev/null 2>&1; }
cleanup_quiet

as_root() { docker exec "$C" "$@"; }
# curl through the guard as hunter: prints "<status> <reason>" (reason from X-Bounty-Guard)
req() {
  local actor=$1; shift
  docker exec "$C" bounty-run --actor "$actor" -- curl -s -o /dev/null -m 20 \
    -w '%{http_code} %header{x-bounty-guard}' "$@" 2>/dev/null | sed 's/refused; reason=//'
}
body() { local actor=$1; shift; docker exec "$C" bounty-run --actor "$actor" -- curl -s -m 20 "$@" 2>/dev/null; }
flows() { as_root sh -c "cat $VAR/flows/$1/*.jsonl 2>/dev/null"; }
use() { INTIGRITI_USERNAME=tester host/bounty program use "$1" >/dev/null 2>&1; }
jget() { python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(eval(sys.argv[1]))' "$1"; }

echo "== setup (local only)"
if [ -z "${BOUNTY_TEST_NO_BUILD:-}" ]; then
  docker build -q -t "$IMAGE" container/ >/dev/null || { echo "image build failed"; exit 1; }
fi
docker network create --internal --subnet 203.0.113.0/24 "$NET" >/dev/null
docker network create --internal --subnet 10.99.0.0/24 "$NETI" >/dev/null

mkdir -p "$WS/testca"
docker run --rm --network none -v "$WS/testca":/w "$IMAGE" sh -c '
  cd /w
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=guard-test CA" -keyout ca.key -out ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=app.acme.test" -keyout leaf.key -out leaf.csr 2>/dev/null
  printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nsubjectAltName=DNS:app.acme.test,DNS:deep.app.acme.test,DNS:js2.acme.test,DNS:js3.acme.test,DNS:js4.acme.test,DNS:acme.test,DNS:community.acme.test,DNS:legacy.acme.test,DNS:other.test,DNS:shop.other.test,DNS:unrelated.test,DNS:whoami.recon.test,DNS:intranet.acme.test,DNS:meta.acme.test,IP:10.99.0.10,IP:203.0.113.10\n" > ext
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out leaf.pem 2>/dev/null
  chmod 644 *' || { echo "test CA failed"; exit 1; }

docker run -d --name "$T" --network "$NET" --ip 203.0.113.10 \
  -v "$WS/testca":/w:ro -v "$ROOT/tests/bounty-guard-target.py":/srv/target.py:ro \
  "$IMAGE" python3 /srv/target.py /w/leaf.pem /w/leaf.key /tmp/requests.log >/dev/null
docker network connect --ip 10.99.0.10 "$NETI" "$T"

# Fake programs, shaped like the real Dropbox profile: wildcard, out-of-scope host inside it, a url
# entry without scheme, an "other" entry holding a hostname, identification templates.
python3 - "$WS" <<'PY'
import json, os, sys
ws = sys.argv[1]
def prog(handle, ins, outs, rps=2, ua="Intigriti - <username> - <user agent>",
         hdr="X-Intigriti-Username: {Username}", extra_rules=None):
    rules = {"version": "1", "changed_at": None, "safe_harbour": True, "rate_limit_rps": rps,
             "automation": "forbidden" if rps == 0 else ("unknown" if rps is None else "allowed"),
             "intigriti_me": True, "user_agent": ua, "request_header": hdr, "ai_use": "allowed-disclosed",
             "text": "test"}
    rules.update(extra_rules or {})
    p = {"schema": 1, "handle": handle, "platform": "intigriti", "platform_id": handle, "name": handle,
         "url": "https://app.intigriti.com/x", "status": "open", "confidentiality": "public",
         "industry": "Test", "detail": "ok", "synced_at": "2026-11-14T00:00:00Z", "first_seen_at": None,
         "bounty": {"min": 1, "max": 2, "currency": "EUR", "min_eur": 1, "max_eur": 2},
         "scope": {"version": "1", "changed_at": None,
                   "in": [dict(type=t, value=v, tier="tier-1", description="") for t, v in ins],
                   "out": [dict(type=t, value=v, description="") for t, v in outs]},
         "rules": rules, "legal_basis": "program"}
    d = os.path.join(ws, "programs", handle)
    os.makedirs(d, exist_ok=True)
    json.dump(p, open(os.path.join(d, "program.json"), "w"), indent=1)
ins = [("wildcard", "*.acme.test"), ("domain", "acme.test"), ("url", "other.test/allowed"),
       ("android", "com.acme.app"), ("other", "Acme Desktop")]
outs = [("domain", "community.acme.test"), ("url", "https://app.acme.test/admin"),
        ("other", "legacy.acme.test"), ("other", "Acme Passwords"),
        ("wildcard", "https://app.acme.test/api/v1/projects/*"), ("wildcard", "*/p2p/*")]
prog("test-acme", ins, outs)
prog("test-acme-int", ins + [("cidr", "10.99.0.0/24")], outs)
prog("test-acme-norate", ins, outs, rps=0)
prog("test-acme-badtpl", ins, outs, hdr="X-Intigriti-Username: {Handle}")
os.makedirs(os.path.join(ws, "config"), exist_ok=True)
json.dump({"hosts": ["whoami.recon.test"], "rate_limit_rps": 2,
           "egress_ip_url": "https://whoami.recon.test/ip"},
          open(os.path.join(ws, "config", "recon-sources.json"), "w"))
PY
mkdir -p "$WS/programs/test-broken" && echo '{"schema": 1, "handle": "test-broken", "scope": ' > "$WS/programs/test-broken/program.json"

# The root filesystem is read-only, so the fake names go into /etc/hosts when the container is made.
BOUNTY_GUARD_ADD_HOSTS=""
for n in app.acme.test deep.app.acme.test js2.acme.test js3.acme.test js4.acme.test acme.test community.acme.test legacy.acme.test other.test shop.other.test unrelated.test whoami.recon.test; do
  BOUNTY_GUARD_ADD_HOSTS="$BOUNTY_GUARD_ADD_HOSTS $n:203.0.113.10"
done
export BOUNTY_GUARD_ADD_HOSTS="$BOUNTY_GUARD_ADD_HOSTS notls.acme.test:203.0.113.10 intranet.acme.test:10.99.0.10 meta.acme.test:169.254.169.254 intranet.unrelated.test:10.99.0.10"
host/bounty guard start || { echo "guard start failed"; docker logs "$C" | tail; exit 1; }
docker network connect --ip 203.0.113.2 "$NET" "$C"
docker network connect --ip 10.99.0.2 "$NETI" "$C"
as_root sh -c 'cp /bounty/testca/ca.pem /usr/local/share/ca-certificates/guard-test-ca.crt && update-ca-certificates >/dev/null 2>&1'
# Restart the guard so it reads the trust store with the test CA (upstream verification stays on).
as_root pkill -9 -u guard; sleep 3
for _ in $(seq 1 20); do [ "$(as_root cat $VAR/guard.json | jget 'd.get("guard")')" = up ] && break; sleep 0.5; done

echo "== (a) no profile: everything refused"
expect "$(req human http://app.acme.test/a)" "403 no-profile" "http to an in-scope-to-be host refused: no-profile"
expect "$(req human https://app.acme.test/a)" "403 no-profile" "https refused: no-profile"
expect "$(req claude https://unrelated.test/a)" "403 no-profile" "claude refused: no-profile"

echo "== program use"
host/bounty program use test-acme-badtpl >/dev/null 2>&1; rc=$?
expect "$rc" 4 "program use with an unknown placeholder exits 4"
host/bounty program use test-broken >/dev/null 2>&1; rc=$?
expect "$rc" 4 "program use with a profile that does not parse exits 4"
env -u INTIGRITI_USERNAME BOUNTY_WORKSPACE="$WS" host/bounty program use test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 2 "program use without INTIGRITI_USERNAME (template needs it) exits 2"
INTIGRITI_USERNAME=tester host/bounty program use test-acme; rc=$?
expect "$rc" 0 "program use test-acme"
state() { as_root cat $VAR/guard.json | jget "$1"; }
wait_state() { for _ in $(seq 1 20); do [ "$(state "$1")" = "$2" ] && return 0; sleep 0.5; done; return 1; }
# Poll guard.json until the expression has the expected value (a read can come back empty while the
# container is busy), then check it once more: the assertion is exact, only the timing is tolerant.
expect_state() { wait_state "$1" "$2"; expect "$(state "$1")" "$2" "$3"; }
wait_state 'd["status"]' active
expect "$(state '(d["status"], d["program"], d["effective_rps"])')" "('active', 'test-acme', 2.0)" "guard.json: active, program, rate"
for _ in $(seq 1 20); do eg=$(as_root cat $VAR/guard.json | jget 'd.get("egress_ip")'); [ "$eg" != None ] && break; sleep 0.5; done
expect "$eg" "198.51.100.20" "egress IP looked up through the (stubbed) recon source"
[ "$eg" = "198.51.100.20" ] || echo "  egress_error: $(state 'd.get("egress_error")')"

echo "== (b) in scope allowed"
expect "$(req human http://app.acme.test/b1)" "200 " "http://app.acme.test (wildcard)"
expect "$(req human https://app.acme.test/b2)" "200 " "https://app.acme.test (TLS intercepted, upstream verified)"
expect "$(req human https://deep.app.acme.test/b3)" "200 " "wildcard matches any depth"
expect "$(req human https://acme.test/b4)" "200 " "apex allowed by its own domain entry"
expect "$(req human https://other.test/allowed/b5)" "200 " "url entry without scheme: path prefix allowed"

echo "== (c) out of scope beats in scope"
expect "$(req human https://community.acme.test/c1)" "403 out-of-scope" "community.acme.test inside *.acme.test"
expect "$(req human https://app.acme.test/admin/c2)" "403 out-of-scope" "out-of-scope url path /admin"
expect "$(req human 'https://app.acme.test/x/..%2fadmin/c3')" "403 out-of-scope" "encoded ../ into /admin"
expect "$(req human https://legacy.acme.test/c4)" "403 out-of-scope" "out-of-scope 'other' entry that is a hostname"
expect "$(req claude https://app.acme.test/api/v1/projects/c5)" "403 out-of-scope" "wildcard with a path: that path is out (BE-50)"
expect "$(req claude https://app.acme.test/api/v1/users/c6)" "200 " "wildcard with a path: the rest of the host stays in scope"
expect "$(req claude https://app.acme.test/v1/p2p/c7)" "403 out-of-scope" "*/p2p/*: that path on any host, at any depth"

echo "== (d) not in scope"
expect "$(req human https://shop.other.test/d1)" "403 not-in-scope" "host of the same organisation, not in scope"
expect "$(req claude https://unrelated.test/d5)" "403 not-in-scope" "unrelated host (not your browser)"
expect "$(req human https://other.test/elsewhere/d2)" "403 not-in-scope" "url entry: path outside the prefix"
expect "$(req human https://other.test/allowedx/d3)" "403 not-in-scope" "url entry: prefix only on segment boundary"
expect "$(req human http://203.0.113.10/d4)" "403 not-in-scope" "IP literal not listed"

echo "== (e) CONNECT / SNI / Host must agree"
expect "$(req human https://app.acme.test/e1 -H 'Host: community.acme.test')" "403 host-mismatch" "Host header differs from CONNECT+SNI"
expect "$(req human http://app.acme.test/e2 -H 'Host: unrelated.test')" "403 host-mismatch" "plain http: Host differs from the URL"
sni=$(docker exec "$C" bounty-run --actor human -- python3 -c '
import socket, ssl
s = socket.create_connection(("127.0.0.1", 8080), timeout=10)
s.sendall(b"CONNECT app.acme.test:443 HTTP/1.1\r\nHost: app.acme.test:443\r\n\r\n")
assert b" 200" in s.recv(4096)
t = ssl.create_default_context().wrap_socket(s, server_hostname="deep.app.acme.test")
t.sendall(b"GET /e3 HTTP/1.1\r\nHost: deep.app.acme.test\r\nConnection: close\r\n\r\n")
data = b""
while True:
    c = t.recv(4096)
    if not c: break
    data += c
head = data.split(b"\r\n\r\n")[0].decode()
print(head.split()[1], [l.split("reason=")[1] for l in head.split("\r\n") if "reason=" in l][0] if "reason=" in head else "")
' 2>&1 | grep -v '^bounty-guard: ' | tail -1)
expect "$sni" "403 host-mismatch" "CONNECT target differs from SNI+Host"

echo "== (f) internal addresses"
expect "$(req human https://intranet.acme.test/f1)" "403 internal-address" "in-scope name resolving to 10.99.0.10 refused"
expect "$(req human http://meta.acme.test/f2)" "403 internal-address" "in-scope name resolving to 169.254.169.254 refused"
use test-acme-int
expect "$(req human https://intranet.acme.test/f3)" "200 " "allowed once the profile lists 10.99.0.0/24"
expect "$(req human https://10.99.0.10/f4)" "200 " "listed CIDR also allows the IP literal"
use test-acme

echo "== (f3) a refusal names the host and who sent you there; no signed value in what Claude can read (BE-74, BE-75)"
out=$(docker exec "$C" bounty-run --actor human -- curl -sL -m 20 https://app.acme.test/go/out 2>"$WS/go.err")
case "$out" in *"for the active program (community.acme.test)"*"app.acme.test sent you on to community.acme.test, which this program excludes."*)
  check ok "refusal body: the refused host and the site that sent you on";; *) check bad "refusal body: the refused host and the site that sent you on (got: $out)";; esac
out=$(body claude https://community.acme.test/landing)
case "$out" in *"sent you on"*|"") check bad "Claude's refusal says nothing about your browsing (got: $out)";; *) check ok "Claude's refusal says nothing about your browsing";; esac
sleep 2
out=$(cat "$WS/go.err"; host/bounty flows --handle test-acme --tail 20; host/bounty flows --handle test-acme --tail 20 --json; host/bounty guard status; host/bounty guard status --json; as_root bounty-ctl status --json)
expect "$(grep -c 'landing?sig=\[redacted\]' <<<"$out") $(grep -c s1gned-value <<<"$out")" "6 0" "a signed value is hidden in flows, guard status and bounty-run's line"

echo "== (f2) a refusal is identifiable from curl's output alone (BE-36)"
first=$(body human https://intranet.acme.test/f5 | head -1)
expect "$first" "bounty-guard REFUSED (internal-address): this response is from the scope guard, not the target" \
  "refusal body: first line names the guard and the reason"
err=$(docker exec "$C" bounty-run --actor human -- curl -sf -o /dev/null https://intranet.acme.test/f6 2>&1 >/dev/null); rc=$?
case "$err" in
  *"bounty-guard: REFUSED GET https://intranet.acme.test/f6 — internal-address (this is the guard, not the target)"*"bounty-guard: 1 request refused by the guard"*)
    check ok "bounty-run prints a stderr line per refusal and a count";;
  *) check bad "bounty-run prints a stderr line per refusal and a count (got: $err)";; esac
expect "$rc" 22 "bounty-run keeps the command's exit code (curl -f on 403)"
err=$(docker exec "$C" bounty-run --actor claude -- curl -s -o /dev/null https://intranet.acme.test/f7 2>&1 >/dev/null)
case "$err" in *"REFUSED GET https://intranet.acme.test/f7 — internal-address"*) check ok "stderr refusal line for --actor claude";;
  *) check bad "stderr refusal line for --actor claude (got: $err)";; esac
err=$(docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null https://app.acme.test/f8 2>&1 >/dev/null)
expect "$err" "" "no bounty-guard line for an allowed request"

echo "== (f3) responses the guard makes itself carry its marker and are logged (BE-40, BE-28)"
# gone.acme.test has no address; app.acme.test:81 has no listener; notls.acme.test is not on the certificate.
for c in "https://gone.acme.test/f9 dns" "http://app.acme.test:81/f10 connect" "https://notls.acme.test/f11 tls"; do
  read -r u why <<<"$c"
  out=$(docker exec "$C" bounty-run --actor human -- curl -s -m 20 -w '\n%{http_code} %header{x-bounty-guard}' "$u" 2>"$WS/ge.err")
  expect "$(echo "$out" | head -1) | $(echo "$out" | tail -1)" \
    "bounty-guard ERROR ($why): this response is from the scope guard, not the target | 502 error; reason=$why" \
    "$why: 502 with X-Bounty-Guard: error and the body line"
  grep -q "bounty-guard: ERROR GET $u — $why (this is the guard, not the target)" "$WS/ge.err" \
    && check ok "$why: bounty-run prints the guard's error line" || check bad "$why: bounty-run prints the guard's error line ($(cat "$WS/ge.err"))"
  sleep 0.5
  got=$(flows test-acme | python3 -c 'import json,sys; print([(r["decision"], r.get("guard_error"), bool(r.get("error"))) for r in map(json.loads, filter(str.strip, sys.stdin)) if r["url"]==sys.argv[1]])' "$u")
  expect "$got" "[('allowed', '$why', True)]" "$why: flow-log record with guard_error and the error text"
done

echo "== (g) nothing leaves except through the guard"
out=$(docker exec "$C" bounty-run --actor human -- curl -s -m 5 --noproxy '*' -o /dev/null -w '%{http_code}' http://203.0.113.10/g1 2>&1)
expect "$out" "000" "curl --noproxy as hunter cannot connect (203.0.113.10 via eth1)"
out=$(docker exec "$C" bounty-run --actor human -- bash -c 'timeout 5 bash -c "exec 3<>/dev/tcp/203.0.113.10/443" 2>/dev/null && echo open || echo blocked')
expect "$out" "blocked" "raw TCP connect as hunter blocked"
out=$(docker exec "$C" bash -c 'timeout 5 bash -c "exec 3<>/dev/tcp/203.0.113.10/80" 2>/dev/null && echo open || echo blocked')
expect "$out" "blocked" "raw TCP connect as root blocked too (only uid guard)"
out=$(docker exec "$C" bounty-run --actor human -- python3 -c '
import socket
ns = [l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver")][0]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"\x00", (ns, 53)); print("sent")
except OSError: print("blocked")')
expect "$out" "blocked" "DNS to the resolver as hunter blocked (only the guard resolves)"
out=$(docker exec "$C" bounty-run --actor human -- python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 8080), timeout=10)
s.sendall(b"CONNECT app.acme.test:80 HTTP/1.1\r\nHost: app.acme.test:80\r\n\r\n")
s.recv(4096)
s.sendall(b"\x16\x00\x00rawbytes\r\n\r\n")
s.settimeout(5)
d = b""
try:
    while True:
        c = s.recv(4096)
        if not c: break
        d += c
except Exception: pass
# The target is a Python http.server: anything it answered carries "Server: BaseHTTP".
print("relayed" if b"BaseHTTP" in d else "not-relayed")')
expect "$out" "not-relayed" "raw (non-HTTP) bytes through a CONNECT tunnel are not relayed"
out=$(as_root ip6tables -S OUTPUT | head -1)
expect "$out" "-P OUTPUT DROP" "IPv6 OUTPUT policy DROP"

echo "== (i) identification added, actor header stripped"
echo_json=$(body claude https://app.acme.test/i1 -A 'TestAgent/1.0' -H 'X-Intigriti-Username: spoofed')
expect "$(echo "$echo_json" | jget '{k.lower(): v for k, v in d["headers"].items()}.get("x-intigriti-username")')" "tester" "X-Intigriti-Username replaced with the configured username"
expect "$(echo "$echo_json" | jget '{k.lower(): v for k, v in d["headers"].items()}.get("user-agent")')" "Intigriti - tester - TestAgent/1.0" "User-Agent rewritten from the template"
expect "$(echo "$echo_json" | jget '[k for k in d["headers"] if k.lower()=="x-bounty-actor"]')" "[]" "X-Bounty-Actor not forwarded"
echo_json=$(body human http://app.acme.test/i2 -H 'User-Agent:' -H 'X-Bounty-Actor: tool:mytool')
expect "$(echo "$echo_json" | jget '{k.lower(): v for k, v in d["headers"].items()}.get("user-agent")')" "Intigriti - tester - kali-lab" "missing User-Agent becomes kali-lab"
expect "$(echo "$echo_json" | jget '[k for k in d["headers"] if k.lower()=="x-bounty-actor"]')" "[]" "X-Bounty-Actor stripped on plain http too"

echo "== keep-alive: one client connection reuses one upstream connection (BE-33)"
# Before BE-33 every request opened (and TLS-handshook) its own upstream connection, closed after
# the answer. Now the client's keep-alive connection keeps one upstream connection per host.
sleep 10   # human burst bucket full again: the time below is the guard's, not the rate limit's
got=$(docker exec "$C" bounty-run --actor human -- sh -c 'u=""; for i in $(seq 1 20); do u="$u https://app.acme.test/ka-$i"; done; s=$(date +%s%N); curl -s --http1.1 -m 30 $u; echo "ms $(( ($(date +%s%N) - s) / 1000000 ))"')
expect "$(echo "$got" | python3 -c 'import json,sys; r=[json.loads(l) for l in sys.stdin if l.startswith("{")]; print(len(r), len({x["conn"] for x in r}))')" \
       "20 1" "20 keep-alive HTTP/1.1 requests all answered, over one upstream connection"
echo "  20 sequential GETs on one client connection: $(echo "$got" | sed -n 's/^ms //p') ms"

echo "== a reused connection only serves the host it was opened for (BE-33)"
# One plain-HTTP client connection asking three hosts that all resolve to 203.0.113.10.
got=$(docker exec "$C" bounty-run --actor human -- python3 -c '
import http.client, json
c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=15)
by = {}
for h in ("app.acme.test", "acme.test", "app.acme.test", "deep.app.acme.test", "acme.test"):
    c.request("GET", "http://%s/share" % h, headers={"Host": h})
    by.setdefault(h, set()).add(json.loads(c.getresponse().read())["conn"])
print(all(len(v) == 1 for v in by.values()), len(set.union(*by.values())))')
expect "$got" "True 3" "three hosts on one IP: each reuses its own upstream connection, none shares another's"

echo "== idle upstream connections don't accumulate (BE-33)"
docker exec "$C" bounty-run --actor human -- sh -c 'for i in $(seq 1 15); do curl -s -o /dev/null -m 15 https://app.acme.test/idle-$i; done'
n=""
for _ in $(seq 1 20); do n=$(body human https://app.acme.test/conns | tr -d '[:space:]'); [ "$n" = 1 ] && break; sleep 0.5; done
expect "$n" 1 "after 15 separate clients and the runs above, only the connection asking is open at the target"

echo "== browsers: parallel requests offering HTTP/2 (Burp's browser) all answered"
# With HTTP/2 on, one multiplexed stream hung forever inside the guard (server_connect re-pinned the
# address then) and a page waited on it. The guard speaks HTTP/1.1 only, so clients fall back to it.
got=$(docker exec "$C" bounty-run --actor human -- sh -c 'u=""; for i in $(seq 1 6); do u="$u -o /dev/null https://app.acme.test/h2-$i"; done; curl -s --http2 --parallel --parallel-max 6 -m 20 -w "%{http_version}/%{http_code} " $u')
expect "$(echo $got)" "1.1/200 1.1/200 1.1/200 1.1/200 1.1/200 1.1/200" "6 parallel requests offering HTTP/2 answered over HTTP/1.1"

echo "== DNS rebinding: connect only to the checked address (BE-33)"
# rebind.acme.test is a Docker DNS alias of a second target (203.0.113.11 and 10.99.0.11); moving
# the alias between its networks changes what the name resolves to, as a rebinding DNS server would.
docker run -d --name "$RB" --network "$NET" --ip 203.0.113.11 --network-alias rebind.acme.test \
  -v "$WS/testca":/w:ro -v "$ROOT/tests/bounty-guard-target.py":/srv/target.py:ro \
  "$IMAGE" python3 /srv/target.py /w/leaf.pem /w/leaf.key /tmp/requests.log >/dev/null
docker network connect --ip 10.99.0.11 "$NETI" "$RB"
rebind_to() {  # NET|NETI: point rebind.acme.test at the second target's address on that network
  local from=$NET ip=10.99.0.11 ip_from=203.0.113.11
  [ "$1" = "$NET" ] && { from=$NETI; ip=203.0.113.11; ip_from=10.99.0.11; }
  docker network disconnect "$1" "$RB" && docker network connect --ip "$ip" --alias rebind.acme.test "$1" "$RB" &&
    docker network disconnect "$from" "$RB" && docker network connect --ip "$ip_from" "$from" "$RB"
  for _ in $(seq 1 20); do [ "$(docker exec -u guard "$C" getent hosts rebind.acme.test | cut -d' ' -f1)" = "$ip" ] && return 0; sleep 0.5; done
  echo "  (rebind.acme.test did not move to $ip)"
}
local_ip() { body human "$1" | jget 'd.get("local")' 2>/dev/null; }
use test-acme   # reload: empty DNS cache
expect "$(local_ip http://rebind.acme.test/r1)" "203.0.113.11" "rebind.acme.test on a public address: allowed"
rebind_to "$NETI"
expect "$(local_ip http://rebind.acme.test/r2)" "203.0.113.11" "name rebound to 10.99.0.11: a new connection still goes to the address the guard checked"
use test-acme   # reload: the guard resolves again
expect "$(req human http://rebind.acme.test/r3)" "403 internal-address" "once the guard resolves again: refused internal-address"
# A connection kept alive across a reload is only reused if its address passes the new profile.
use test-acme-int
as_root rm -f /tmp/be33-go
docker exec "$C" bounty-run --actor human -- python3 -c '
import http.client, json, os, time
c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=15)
def get(p):
    c.request("GET", "http://rebind.acme.test" + p, headers={"Host": "rebind.acme.test"})
    r = c.getresponse()
    b = r.read()
    print(r.status, json.loads(b)["local"] if r.status == 200 else r.headers.get("X-Bounty-Guard", "").split("=")[-1], flush=True)
get("/r4")
for _ in range(60):
    if os.path.exists("/tmp/be33-go"):
        break
    time.sleep(0.5)
get("/r5")' > "$WS/rebind.out" 2>"$WS/rebind.err" &
pyp=$!
for _ in $(seq 1 30); do [ -s "$WS/rebind.out" ] && break; sleep 0.5; done
rebind_to "$NET"
use test-acme
as_root touch /tmp/be33-go
wait $pyp
expect "$(sed -n 1p "$WS/rebind.out")" "200 10.99.0.11" "profile lists 10.99.0.0/24: allowed, connection to 10.99.0.11 kept alive"
expect "$(sed -n 2p "$WS/rebind.out")" "403 internal-address" "switched to a profile without it: that connection isn't reused, though the name now resolves publicly"
got=""
for _ in $(seq 1 10); do got=$(local_ip http://rebind.acme.test/r6); [ "$got" = 203.0.113.11 ] && break; sleep 0.5; done
expect "$got" "203.0.113.11" "once that connection is closed: allowed again on the public address"
docker rm -f "$RB" >/dev/null 2>&1

echo "== tools through bounty-run (proxy flag + actor header injected)"
as_root sh -c 'printf "t1\nt2\n" > /home/hunter/words && chown hunter /home/hunter/words'
docker exec "$C" bounty-run --actor human -- ffuf -s -u https://app.acme.test/ffuf-FUZZ -w /home/hunter/words >/dev/null 2>&1
docker exec "$C" bounty-run --actor human -- httpx-toolkit -silent -duc -u https://app.acme.test/httpx-probe >/dev/null 2>&1
docker exec "$C" bounty-run --actor human -- katana -silent -duc -d 1 -u https://app.acme.test/katana-start >/dev/null 2>&1
as_root sh -c 'cat > /home/hunter/t.yaml <<EOF
id: guard-test
info: {name: guard test, author: test, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/nuclei-probe"]
    matchers: [{type: status, status: [200]}]
EOF
chown hunter /home/hunter/t.yaml'
docker exec "$C" bounty-run --actor human -- nuclei -silent -duc -ni -t /home/hunter/t.yaml -u https://app.acme.test >/dev/null 2>&1
sleep 1
fl=$(flows test-acme)
for t in ffuf:ffuf-t1 httpx-toolkit:httpx-probe katana:katana-start nuclei:nuclei-probe; do
  name=${t%%:*}; marker=${t#*:}
  line=$(echo "$fl" | grep "/$marker" | head -1)
  got=$(echo "$line" | jget '(d.get("actor"), d.get("decision"), d.get("status"))')
  expect "$got" "('tool:$name', 'allowed', 200)" "$name goes through the guard, logged as tool:$name"
done

echo "== (j) every request in the flow log with actor / decision / reason"
fl=$(flows test-acme)
chk() {  # marker actor decision reason
  local n line
  n=$(echo "$fl" | grep -c "/$1\"" || true)
  line=$(echo "$fl" | grep "/$1\"" | head -1)
  expect "$n:$(echo "$line" | jget '(d["actor"], d["decision"], d["reason"], d["egress_ip"] is not None or d["reason"] is not None)')" \
         "1:('$2', '$3', $4, True)" "flow log: $1 -> $2 $3 $4"
}
chk b2 human allowed None
chk c1 human refused "'out-of-scope'"
chk d1 human refused "'not-in-scope'"
chk e1 human refused "'host-mismatch'"
chk f1 human refused "'internal-address'"
chk i1 claude allowed None
chk i2 "tool:mytool" allowed None
fl0=$(flows _none)
expect "$(echo "$fl0" | grep -c '"no-profile"')" 3 "no-profile refusals logged (flows/_none, program null)"
line=$(echo "$fl" | grep '/b2"' | head -1)
expect "$(echo "$line" | jget 'sorted(d)')" "['actor', 'category', 'decision', 'egress_ip', 'flow_id', 'host', 'ip', 'method', 'ms', 'program', 'reason', 'req_bytes', 'resp_bytes', 'status', 'ts', 'url']" "flow log line has the CONTRACTS §5 fields"
expect "$(echo "$line" | jget '(d["ip"], d["egress_ip"], d["category"])')" "('203.0.113.10', '198.51.100.20', 'target')" "flow log: ip, egress_ip, category"
mitm=$(as_root sh -c "cat $VAR/flows/test-acme/*.mitm | wc -c")
[ "$mitm" -gt 1000 ] && check ok ".mitm flow file written ($mitm bytes)" || check bad ".mitm flow file written"
leaks=$(docker exec "$T" python3 -c '
import json
bad = [l for l in open("/tmp/requests.log")
       if "x-intigriti-username" not in [k.lower() for k in json.loads(l)["headers"]]]
print(len(bad))')
expect "$leaks" 0 "target saw no request that bypassed the guard (all carry the guard's header)"

echo "== (h) rate limit (2 req/s, wait up to 10 s; tools strict, your browser may burst 20)"
sleep 2
start=$(python3 -c 'import time; print(time.time())')
res=$(docker exec "$C" bounty-run --actor human -- bash -c '
  for i in $(seq 1 25); do curl -s -o /dev/null -m 30 -H "X-Bounty-Actor: tool:ratetest" -w "%{http_code} %header{x-bounty-guard}\n" https://app.acme.test/h$i & done; wait')
secs=$(python3 -c "import time; print(round(time.time()-$start, 1))")
ok200=$(echo "$res" | grep -c '^200')
limited=$(echo "$res" | grep -c 'rate-limited')
echo "  25 parallel requests: $ok200 allowed, $limited rate-limited, ${secs}s"
python3 -c "import sys; sys.exit(0 if $secs >= 9.0 else 1)" && check ok "allowed requests spread over >= 9 s" || check bad "allowed requests spread over >= 9 s (${secs}s)"
[ "$ok200" -le 22 ] && [ "$limited" -ge 3 ] && [ $((ok200 + limited)) -eq 25 ] \
  && check ok "beyond 10 s of queue: refused rate-limited" || check bad "beyond 10 s of queue: refused rate-limited"
fl=$(flows test-acme)
expect "$(echo "$fl" | grep '"rate-limited"' | grep -c '/h[0-9]*"')" "$limited" "rate-limited refusals are in the flow log"
# the human bucket idled during the tool burst (>= 10 s at 2 req/s refills it); strict spacing
# would need >= 4.5 s for 10 requests
start=$(python3 -c 'import time; print(time.time())')
res=$(docker exec "$C" bounty-run --actor human -- bash -c '
  for i in $(seq 1 10); do curl -s -o /dev/null -m 30 -w "%{http_code}\n" https://app.acme.test/hb$i & done; wait')
secs=$(python3 -c "import time; print(round(time.time()-$start, 1))")
echo "  10 parallel human requests: ${secs}s"
expect "$(echo "$res" | grep -c '^200')" 10 "human burst of 10: all allowed"
python3 -c "import sys; sys.exit(0 if $secs < 3.5 else 1)" && check ok "human burst not spaced (< 3.5 s)" || check bad "human burst not spaced (${secs}s)"
# BE-41: your browser queues instead of being refused: 44 at once = 20 burst + 24 slots of 0.5 s, the
# last ~12 s out (beyond the tools' 10 s); a request in another bucket meanwhile isn't held up by the queue
sleep 6   # human bucket full again
start=$(python3 -c 'import time; print(time.time())')
docker exec "$C" bounty-run --actor human -- bash -c '
  for i in $(seq 1 44); do curl -s -o /dev/null -m 40 -w "%{http_code} %header{x-bounty-guard}\n" https://app.acme.test/hq$i & done; wait' >"$WS/hq.txt" &
qpid=$!
sleep 2
t0=$(python3 -c 'import time; print(time.time())')
other=$(docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -m 10 -w '%{http_code}' https://whoami.recon.test/ip)   # recon-source bucket
osecs=$(python3 -c "import time; print(round(time.time()-$t0, 1))")
wait $qpid
secs=$(python3 -c "import time; print(round(time.time()-$start, 1))")
echo "  44 parallel human requests: ${secs}s; meanwhile a recon-source request: $other in ${osecs}s"
grep -v '^200' "$WS/hq.txt" | sort | uniq -c | sed 's/^/  not 200: /'
expect "$(grep -c '^200' "$WS/hq.txt")" 44 "human burst of 44 at 2 req/s: all allowed, none rate-limited"
python3 -c "import sys; sys.exit(0 if $secs >= 10.5 else 1)" && check ok "queued past the tools' 10 s at the program rate (${secs}s)" || check bad "human queue paced at the program rate (${secs}s)"
[ "$other" = 200 ] && python3 -c "import sys; sys.exit(0 if $osecs < 4 else 1)" \
  && check ok "a request in another bucket isn't held up by the queued ones" || check bad "other bucket held up: $other in ${osecs}s"
expect "$(as_root cat $VAR/guard.json | jget 'd["drops"].get("rate-limited", 0)')" 0 "no rate-limited drops of yours in guard status"

echo "== (k) guard killed: nothing leaves until the supervisor restarts it"
r0=$(as_root cat $VAR/guard.json | jget 'd["guard_restarts"]')
as_root pkill -9 -u guard
out=$(req human https://app.acme.test/k1)
expect "${out%% *}" "000" "proxy request fails while the guard is down"
out=$(docker exec "$C" bounty-run --actor human -- curl -s -m 3 --noproxy '*' -o /dev/null -w '%{http_code}' https://app.acme.test/k2 2>&1)
expect "$out" "000" "direct request fails while the guard is down"
back=""
for _ in $(seq 1 30); do
  [ "$(req human https://app.acme.test/k3 | cut -d' ' -f1)" = 200 ] && { back=yes; break; }
  sleep 0.5
done
expect "$back" yes "guard back within 15 s, traffic flows again (same profile, from tmpfs)"
r1=$(as_root cat $VAR/guard.json | jget 'd["guard_restarts"]')
[ "$r1" -gt "$r0" ] && check ok "guard.json counts the restart ($r0 -> $r1)" || check bad "guard.json counts the restart"

echo "== (k2) firewall tampered: guard stopped, rules restored"
as_root iptables -I OUTPUT 1 -j ACCEPT
for _ in $(seq 1 20); do as_root bounty-firewall check && break; sleep 0.5; done
as_root bounty-firewall check && check ok "supervisor re-locked the firewall" || check bad "supervisor re-locked the firewall"
as_root grep -q "firewall changed: guard stopped" $VAR/guard-events.log \
  && check ok "guard was stopped while the rules were wrong" || check bad "guard was stopped while the rules were wrong"
for _ in $(seq 1 30); do [ "$(req human https://app.acme.test/k4 | cut -d' ' -f1)" = 200 ] && break; sleep 0.5; done

echo "== (n) a sync changes the active program.json: reloaded without a manual step"
edit_profile() {  # python expression over p (the profile), written like a sync does (temp + rename)
  python3 - "$WS/programs/test-acme/program.json" "$1" <<'PY'
import json, os, sys
path, expr = sys.argv[1], sys.argv[2]
p = json.load(open(path))
exec(expr)
tmp = path + ".tmp"
json.dump(p, open(tmp, "w"), indent=1)
os.replace(tmp, path)
PY
}
expect "$(req human https://deep.app.acme.test/n1)" "200 " "deep.app.acme.test in scope before the change"
edit_profile 'p["scope"]["out"].append({"type": "domain", "value": "deep.app.acme.test", "description": ""}); p["scope"]["version"] = "2"'
start=$(python3 -c 'import time; print(time.time())')
got=""
for _ in $(seq 1 40); do
  got=$(req human https://deep.app.acme.test/n2)
  [ "$got" = "403 out-of-scope" ] && break
  sleep 0.5
done
secs=$(python3 -c "import time; print(round(time.time()-$start, 1))")
expect "$got" "403 out-of-scope" "host that just left scope refused without a manual command (${secs}s)"
python3 -c "import sys; sys.exit(0 if $secs <= 12 else 1)" && check ok "picked up within ~10 s" || check bad "picked up within ~10 s (${secs}s)"
expect "$(req human https://app.acme.test/n3)" "200 " "rest of the scope still allowed, identification kept"
wait_state 'd["scope_version"]' 2
# Only the newest record: older ones include failed reloads, whose "to" is {} (no scope_version).
expect_state '(lambda r: (r["trigger"], r["from"].get("scope_version"), r["to"].get("scope_version"), r["result"]))(d["reloads"][-1])' \
       "('program.json changed', '1', '2', 'active')" "reload logged in guard.json reloads (scope 1 -> 2)"
edit_profile 'p["rules"]["request_header"] = "X-Intigriti-Username: {Nickname}"; p["rules"]["version"] = "2"'
for _ in $(seq 1 40); do got=$(req human https://app.acme.test/n4); [ "$got" = "403 no-profile" ] && break; sleep 0.5; done
expect "$got" "403 no-profile" "profile now has an unknown placeholder: fail closed, refuse everything"
wait_state 'd["status"]' error
expect "$(state 'd["status"], "Nickname" in (d["last_error"] or "")')" "('error', True)" "guard.json says error and why"
edit_profile 'p["rules"]["request_header"] = "X-Intigriti-Username: {Username}"; p["rules"]["version"] = "3"'
for _ in $(seq 1 40); do got=$(req human https://app.acme.test/n5); [ "$got" = "200 " ] && break; sleep 0.5; done
expect "$got" "200 " "fixed profile picked up again, username kept from program use"
echo_json=$(body human https://app.acme.test/n6)
expect "$(echo "$echo_json" | jget '{k.lower(): v for k, v in d["headers"].items()}.get("x-intigriti-username")')" "tester" "header still filled after automatic reloads"

echo "== (o) nothing inside kali-bounty can change policy or evidence"
day=$(date -u +%Y%m%d)
try_as() {  # actor, shell snippet -> ok | denied
  docker exec "$C" bounty-run --actor "$1" -- bash -c "$2" >/dev/null 2>&1 && echo ok || echo denied
}
for actor in human claude; do
  expect "$(try_as $actor 'echo x >> /bounty/programs/test-acme/program.json')" denied "$actor: write program.json"
  expect "$(try_as $actor 'echo test-acme-int > /bounty/active')" denied "$actor: write /bounty/active"
  expect "$(try_as $actor 'echo {} > /bounty/config/recon-sources.json')" denied "$actor: write config/recon-sources.json"
  expect "$(try_as $actor 'mv /bounty/programs/test-acme /bounty/programs/x')" denied "$actor: rename a program folder"
  expect "$(try_as $actor "echo x >> $VAR/flows/test-acme/$day.jsonl")" denied "$actor: append to the flow log"
  expect "$(try_as $actor "echo x >> $VAR/guard.json")" denied "$actor: write guard.json"
  expect "$(try_as $actor "cat $VAR/ca/mitmproxy-ca.pem")" denied "$actor: read the CA key"
  expect "$(try_as $actor "echo x >> $VAR/ca/mitmproxy-ca.pem")" denied "$actor: write the CA key"
  expect "$(try_as $actor 'cat /dev/shm/bounty-guard-run/conf/mitmproxy-ca.pem')" denied "$actor: read the guard's tmpfs CA copy"
  expect "$(try_as $actor 'cat /dev/shm/bounty-guard/policy.json')" denied "$actor: read the policy snapshot (holds the username)"
  expect "$(try_as $actor 'echo {} > /dev/shm/bounty-guard/policy.json')" denied "$actor: write the policy snapshot"
  expect "$(try_as $actor 'echo x > recon/out-$RANDOM.txt && pwd | grep -qx /bounty/work/test-acme')" ok "$actor: writes its output in /bounty/work/test-acme/recon"
done
expect "$(as_root stat -c '%U:%G %a' /dev/shm/bounty-guard /dev/shm/bounty-guard/policy.json | tr '\n' ' ')" \
       "root:guard 750 root:guard 640 " "policy snapshot root-owned, not writable by hunter"
expect "$(as_root stat -c '%U:%G %a' $VAR $VAR/ca/mitmproxy-ca.pem $VAR/flows | tr '\n' ' ')" \
       "root:guard 750 guard:guard 400 guard:guard 750 " "volume: root:guard 0750, CA key guard-only, flows guard-owned"
expect "$(as_root sh -c 'grep -c "PRIVATE KEY" /usr/local/share/ca-certificates/bounty-guard-ca.crt /etc/ssl/certs/ca-certificates.crt' | tr '\n' ' ')" \
       "/usr/local/share/ca-certificates/bounty-guard-ca.crt:0 /etc/ssl/certs/ca-certificates.crt:0 " "trust store has the CA certificate only, no key"
expect "$(docker port "$C" | tr '\n' ' ')" "8080/tcp -> 127.0.0.1:$PORT " "only 8080 published (127.0.0.1); claude port 8082 is not"
expect "$(docker exec "$C" bounty-run --actor human -- curl -s -x http://127.0.0.1:8082 -o /dev/null -w '%{http_code}' -m 20 https://app.acme.test/o-claudeport 2>/dev/null)" \
       "200" "claude port 8082 works inside the container"
sleep 1
expect "$(flows test-acme | grep '/o-claudeport"' | jget 'd["actor"]')" claude "traffic on 8082 logged as claude"
out=$(host/bounty flows --handle test-acme --tail 500 --json | jget 'sum(1 for r in d if r["url"].endswith("/b2"))')
expect "$out" 1 "host/bounty flows --json reads the flow log via docker exec"
grep -q "https://" < <(host/bounty flows --handle test-acme --tail 3) && check ok "host/bounty flows (text)" || check bad "host/bounty flows (text)"
exp="$WS/export"
CLAUDECODE=1 host/bounty flows --json export test-acme "$exp" >/dev/null 2>&1; rc=$?
[ "$rc" = 64 ] && [ ! -e "$exp" ] && check ok "flows export refused from the copilot" || check bad "flows export refused from the copilot (rc $rc)"
env -u CLAUDECODE host/bounty flows export test-acme "$exp" >/dev/null 2>&1
ls "$exp"/test-acme-flows-*/"$day".jsonl "$exp"/test-acme-flows-*/"$day".mitm >/dev/null 2>&1 \
  && check ok "host/bounty flows export copies .jsonl + .mitm to a Mac folder" || check bad "host/bounty flows export copies .jsonl + .mitm to a Mac folder"

echo "== (p) recon map: only in-scope hosts, through the guard as tools (CONTRACTS §10.2)"
use test-acme
# Written from the Mac side, like `recon passive` does: the container must still be able to add to it.
mkdir -p "$WS/work/test-acme/recon"
cat > "$WS/work/test-acme/recon/hosts.jsonl" <<'EOF'
{"host": "app.acme.test", "scope": "in-scope", "resolves": true, "first_seen": "2026-11-01T00:00:00Z"}
{"host": "community.acme.test", "scope": "out-of-scope", "resolves": true, "first_seen": "2026-11-01T00:00:00Z"}
{"host": "unrelated.test", "scope": "in-scope", "resolves": true, "first_seen": "2026-11-01T00:00:00Z"}
{"host": "gone.acme.test", "scope": "in-scope", "resolves": true, "first_seen": "2026-11-01T00:00:00Z"}
EOF
before=$(flows test-acme | wc -l)
host/bounty recon map >"$WS/map.out" 2>"$WS/map.err"; rc=$?
expect "$rc" 0 "recon map exits 0"
grep -q "bounty: progress: 4/4 done" "$WS/map.err" && check ok "recon map streams progress" || check bad "recon map streams progress ($(tail -2 "$WS/map.err"))"
got=$(python3 -c 'import json,sys; print(sorted({(r["host"], r.get("guard_error")) for r in map(json.loads, open(sys.argv[1])) if r}))' "$WS/work/test-acme/recon/live.jsonl" 2>/dev/null)
expect "$got" "[('acme.test', None), ('app.acme.test', None), ('gone.acme.test', 'dns'), ('other.test', None)]" \
  "mapped: scope entries + in-scope resolving hosts (gone.acme.test only answered by the guard: guard_error dns); never out-of-scope or guard-refused names"
got=$(python3 -c 'import json,sys; print(sorted({r["status"] for r in map(json.loads, open(sys.argv[1])) if r["host"]=="app.acme.test"}))' "$WS/work/test-acme/recon/live.jsonl" 2>/dev/null)
expect "$got" "[200]" "httpx result recorded for app.acme.test"
[ -s "$WS/work/test-acme/recon/urls.jsonl" ] && check ok "katana URLs recorded" || check bad "katana URLs recorded"
sleep 1
new=$(flows test-acme | tail -n +"$((before + 1))")
for a in tool:httpx-toolkit tool:katana; do
  n=$(echo "$new" | python3 -c 'import json,sys; print(sum(1 for l in sys.stdin if l.strip() and json.loads(l).get("actor")==sys.argv[1] and json.loads(l).get("decision")=="allowed"))' "$a")
  [ "$n" -gt 0 ] && check ok "map traffic in the flow log as $a" || check bad "map traffic in the flow log as $a"
done
n=$(echo "$new" | python3 -c 'import json,sys; print(sum(1 for l in sys.stdin if l.strip() and json.loads(l).get("host") in ("community.acme.test","unrelated.test")))')
expect "$n" 0 "map sent nothing towards out-of-scope / not-in-scope names"
got=$(host/bounty recon list test-acme --json | jget '[(r["host"], r["live"]) for r in d if r["host"]=="app.acme.test"]')
expect "$got" "[('app.acme.test', True)]" "recon list shows the mapped host as live"
got=$(host/bounty recon list test-acme --json | jget '[(r["live"], r["status"]) for r in d if r["host"]=="gone.acme.test"]')
expect "$got" "[(False, None)]" "a host only the guard answered for (dns error 502) is dead, not live (BE-40)"
host/bounty recon map >"$WS/map2.out" 2>&1; rc=$?
grep -q "nothing new to map" "$WS/map2.out" && [ "$rc" = 0 ] && check ok "a second map skips hosts mapped in the last 7 days (resume)" || check bad "a second map skips hosts mapped in the last 7 days (rc $rc: $(tail -1 "$WS/map2.out"))"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["hosts"] else 1)' "$WS/work/test-acme/recon/map-order.json" \
  && check ok "recon map writes the interest order for bounty-map" || check bad "recon map writes the interest order for bounty-map"
host/bounty recon map --all >"$WS/map3.out" 2>&1 &
mp=$!
for _ in $(seq 1 20); do docker exec "$C" pgrep -u hunter -f bounty-map >/dev/null && break; sleep 0.5; done
sleep 1
host/bounty recon stop >/dev/null 2>&1; rc=$?
wait $mp; mrc=$?
expect "$rc $mrc" "0 130" "recon stop ends a running map (it exits 130 and keeps what it had)"
docker exec "$C" pgrep -u hunter -f bounty-map >/dev/null && check bad "no map left running after stop" || check ok "no map left running after stop"

echo "== (q) two-account access-control check (CONTRACTS §13)"
use test-acme
SA=aaaaaaaaaaaaaaaaaaaa; SB=bbbbbbbbbbbbbbbbbbbb
for pth in idor protected public own app.js; do
  docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SA; theme=dark" "https://app.acme.test/ac/$pth"
done
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SA" -X POST -d x=1 https://app.acme.test/ac/write
printf 'Cookie: sid=%s\n' "$SA" | host/bounty ac session a --marker alice@acme.test >/dev/null 2>&1; rc=$?
expect "$rc" 0 "ac session a from stdin"
printf 'Cookie: sid=%s\n' "$SB" | host/bounty ac session b >/dev/null 2>&1
printf 'nonsense\n' | host/bounty ac session b >/dev/null 2>&1; rc=$?
expect "$rc" 64 "ac session refuses input without a header line"
printf 'Cookie: sid=%s\n' "$SB" | host/bounty ac session b >/dev/null 2>&1
got=$(host/bounty ac status --json | jget '(d["a"]["names"], d["a"]["markers"], d["b"]["names"])')
expect "$got" "(['Cookie'], 1, ['Cookie'])" "ac status shows header names only"
grep -q "$SA" < <(host/bounty ac status --json) && check bad "ac status never prints a session value" || check ok "ac status never prints a session value"
cand=$(host/bounty ac candidates --json)
got=$(echo "$cand" | jget 'sorted((r["url"].rsplit("/",1)[1], r["safe"]) for r in d)')
expect "$got" "[('idor', True), ('own', True), ('protected', True), ('public', True), ('write', False)]" "candidates: A's requests, static files skipped, POST marked unsafe"
ids=$(echo "$cand" | jget '" ".join(r["flow_id"] for r in d if r["safe"])')
wid=$(echo "$cand" | jget '[r["flow_id"] for r in d if not r["safe"]][0]')
host/bounty ac replay "$wid" >/dev/null 2>&1; rc=$?
expect "$rc" 64 "ac replay refuses a POST without --unsafe"
before=$(docker exec "$T" sh -c 'wc -l < /tmp/requests.log')
host/bounty ac replay $ids >"$WS/ac.out" 2>"$WS/ac.err"; rc=$?
expect "$rc" 0 "ac replay exits 0"
got=$(host/bounty ac results --json | jget 'sorted((r["url"].rsplit("/",1)[1], r["hint"], r["b"]["verdict"], r["none"]["verdict"]) for r in d)')
expect "$got" "[('idor', 'likely-broken-access', 'leak', 'blocked'), ('own', 'none', 'differs', 'blocked'), ('protected', 'none', 'blocked', 'blocked'), ('public', 'public', 'same-as-a', 'same-as-a')]" "verdicts: IDOR flagged, own data and 403 not, public marked public"
sent=$(docker exec "$T" sh -c "tail -n +$((before + 1)) /tmp/requests.log")
n=$(echo "$sent" | grep -c "sid=$SA")
expect "$n" 0 "replays never carried account A's session"
n=$(echo "$sent" | grep -c "sid=$SB")
expect "$n" 4 "each request replayed once as B"
n=$(echo "$sent" | grep -c '"/ac/write"')
expect "$n" 0 "the POST was not replayed"
sleep 1
n=$(flows test-acme | python3 -c 'import json,sys; print(sum(1 for l in sys.stdin if l.strip() and json.loads(l).get("actor")=="tool:ac-check"))')
expect "$n" 8 "replays in the flow log as tool:ac-check (B + none per request)"
grep -rq "$SA" "$WS/work" && check bad "no session value written to the workspace" || check ok "no session value written to the workspace"
grep -q '^600$' < <(as_root sh -c 'stat -c %a /dev/shm/bounty-ac/test-acme/a.json') && check ok "sessions in tmpfs, root 0600" || check bad "sessions in tmpfs, root 0600"
# BE-29: PostgREST writes are judged by the rows they changed, tiny answers are inconclusive.
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SA" -X PATCH -H 'Content-Type: application/json' \
  -H 'Prefer: missing=default, return=minimal' -d '{"title":"x"}' 'https://app.acme.test/rest/v1/notes?id=eq.1'
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SA" -X PATCH -H 'Content-Type: application/json' \
  -d '{"title":"x"}' 'https://app.acme.test/rest/v1/open_notes?id=eq.1'
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SA" -X POST -H 'Content-Type: application/json' \
  -d '{}' 'https://app.acme.test/rest/v1/rpc/accept_invites'
cand=$(host/bounty ac candidates --json)
wids=$(echo "$cand" | jget '" ".join(r["flow_id"] for r in d if "/rest/v1/" in r["url"])')
expect "$(echo "$wids" | wc -w | tr -d ' ')" 3 "candidates include the three PostgREST requests"
host/bounty ac replay $wids >/dev/null 2>&1; rc=$?
expect "$rc" 64 "PostgREST writes still need --unsafe"
before=$(docker exec "$T" sh -c 'wc -l < /tmp/requests.log')
# shellcheck disable=SC2046,SC2086
host/bounty ac replay $wids $(for i in $wids; do printf -- '--unsafe %s ' "$i"; done) >/dev/null 2>"$WS/ac2.err"; rc=$?
expect "$rc" 0 "ac replay --unsafe of the PostgREST requests exits 0"
got=$(host/bounty ac results --json | jget 'sorted((r["url"].split("/rest/v1/")[1], r["hint"], r["b"]["verdict"], r["b"].get("rows"), r["none"]["verdict"], r["none"].get("rows")) for r in d if "/rest/v1/" in r["url"])')
expect "$got" "[('notes?id=eq.1', 'none', 'no-effect', 0, 'no-effect', 0), ('open_notes?id=eq.1', 'likely-broken-access', 'wrote', 1, 'no-effect', 0), ('rpc/accept_invites', 'none', 'inconclusive', None, 'blocked', None)]" "PostgREST: B's write of A's row flagged, no-effect not, 1-byte RPC answer inconclusive"
sent=$(docker exec "$T" sh -c "tail -n +$((before + 1)) /tmp/requests.log")
got=$(echo "$sent" | python3 -c 'import json,sys; print(sorted({(r["path"].split("?")[0].rsplit("/",1)[1], r["headers"].get("Prefer")) for r in map(json.loads, filter(str.strip, sys.stdin))}))')
expect "$got" "[('accept_invites', None), ('notes', 'missing=default, return=representation, count=exact'), ('open_notes', 'return=representation, count=exact')]" "replays ask for the rows back (Prefer merged), the RPC is sent unchanged"
n=$(echo "$sent" | grep -c "sid=$SA")
expect "$n" 0 "PostgREST replays never carried account A's session"
grep -q "B 200 wrote rows=1" < <(host/bounty ac results) && check ok "ac results shows rows=N" || check bad "ac results shows rows=N"
# BE-37: sessions taken from the flows the guard saw; a pasted cURL; B's expiry marked.
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SB" https://app.acme.test/ac/own    # B's page: bob
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$SB" https://app.acme.test/ac/idor   # B's page showing alice
sleep 1
out=$(host/bounty ac session a --from-flows --identify alice@acme.test 2>&1); rc=$?
expect "$rc" 0 "ac session a --from-flows exits 0"
sa_file=$(as_root cat /dev/shm/bounty-ac/test-acme/a.json)
case "$sa_file" in *"sid=$SA"*) check ok "from-flows: A's session taken, not B's newer page that shows A's email";; *) check bad "from-flows: A's session taken, not B's newer page that shows A's email";; esac
case "$out" in *"$SA"*|*"$SB"*) check bad "from-flows prints no session value";; *) check ok "from-flows prints no session value";; esac
got=$(host/bounty ac status --json | jget '(d["a"]["names"], d["a"]["markers"])')
expect "$got" "(['Cookie'], 1)" "from-flows: A's identifier kept as its marker"
host/bounty ac session b --from-flows --identify bob@acme.test >/dev/null 2>&1; rc=$?
grep -q "sid=$SB" < <(as_root cat /dev/shm/bounty-ac/test-acme/b.json) && [ "$rc" = 0 ] && check ok "from-flows: B's session from B's page" || check bad "from-flows: B's session from B's page (rc $rc)"
host/bounty ac session b --from-flows --identify nobody@acme.test >/dev/null 2>"$WS/ff.err"; rc=$?
grep -q "shows 'nobody@acme.test'" "$WS/ff.err" && [ "$rc" = 64 ] && check ok "from-flows: no match exits 64 with a clear message" || check bad "from-flows: no match exits 64 with a clear message (rc $rc)"
# BE-58: both browsers carry the same constant cookie; B's first session is still B's newest request, and A's rows stay listed.
K="consent=kkkkkkkkkkkkkkkkkkkk"
for s in "$SA" "$SB"; do docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -b "sid=$s; $K" https://app.acme.test/ac/own; done
sleep 1
host/bounty ac session b --clear >/dev/null 2>&1
host/bounty ac session a --from-flows --identify alice@acme.test >/dev/null 2>&1; ra=$?
host/bounty ac session b --from-flows --identify bob@acme.test >/dev/null 2>"$WS/ff.err"; rb=$?
got=$(as_root sh -c 'cat /dev/shm/bounty-ac/test-acme/a.json /dev/shm/bounty-ac/test-acme/b.json' | grep -o "sid=[^\"]*" | tr '\n' '|')
expect "$ra $rb $got" "0 0 sid=$SA; $K|sid=$SB; $K|" "from-flows: a cookie both browsers share doesn't make B's requests A's ($(cat "$WS/ff.err"))"
got=$(host/bounty ac candidates --json | jget 'any(r["url"].endswith("/ac/own") for r in d)')
expect "$got" "True" "candidates: a cookie both sessions share doesn't hide A's requests"
printf "curl 'https://app.acme.test/ac/own' \\\\\n  -H 'accept: */*' \\\\\n  -b 'sid=%s' --compressed\n" "$SB" | host/bounty ac session b >/dev/null 2>&1; rc=$?
got=$(host/bounty ac status --json | jget 'd["b"]["names"]')
expect "$rc $got" "0 ['Cookie']" "ac session b accepts a pasted 'Copy as cURL'"
printf 'Cookie: sid=cccccccccccccccccccc\n' | host/bounty ac session b >/dev/null 2>&1
iid=$(host/bounty ac candidates --json | jget '[r["flow_id"] for r in d if r["url"].endswith("/ac/idor")][0]')
host/bounty ac replay "$iid" >/dev/null 2>&1
got=$(host/bounty ac status --json | jget 'd["b"]["expired"]')
expect "$got" "True" "a replay as B answered 401 marks B's session expired?"
grep -q "expired?" < <(host/bounty ac results) && check ok "ac results shows expired?" || check bad "ac results shows expired?"
printf 'Cookie: sid=%s\n' "$SB" | host/bounty ac session b >/dev/null 2>&1
got=$(host/bounty ac status --json | jget 'd["b"]["expired"]')
expect "$got" "False" "setting B again clears expired?"

echo "== (q2) bounty-run --as: Claude sends as a test account without seeing its session (BE-43)"
# Fake unsigned JWTs, built here so no token-shaped literal sits in the repo (gitleaks).
jwt() { python3 -c 'import base64, json, sys
e = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
print(".".join([e({"alg": "none"}), e({"sub": sys.argv[1], "n": int(sys.argv[2])}), "sig" + sys.argv[2]]))' "$1" "$2"; }
J1=$(jwt user_alice 1); J2=$(jwt user_alice 2); JB=$(jwt user_bob 3)
asrun() { docker exec "$C" bounty-run --actor claude "$@"; }
tlog() { docker exec "$T" sh -c 'grep "\"/as/" /tmp/requests.log | tail -1'; }
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $J1" https://app.acme.test/as/me    # A's page: alice
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $J2" https://app.acme.test/as/ping  # refreshed token
host/bounty ac session a --from-flows --identify alice@acme.test >/dev/null 2>&1; rc=$?
expect "$rc" 0 "ac session a --from-flows keeps alice@acme.test as A's identifier"
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $J2" https://app.acme.test/as/ping
sleep 1
out=$(asrun --as a -- curl -s -m 20 -H 'Authorization: Bearer wrong' -w '\n%{http_code}' https://app.acme.test/as/me 2>"$WS/as.err")
expect "$(echo "$out" | tail -1)" 200 "(a) --as a gets 200"
case "$out" in *alice@acme.test*) check ok "(a) the answer is alice's";; *) check bad "(a) the answer is alice's (got: $out)";; esac
expect "$(tlog | jget 'd["auth"]')" "['Bearer $J2']" "(a) the newest token was sent, the command's own Authorization replaced, not merged"
expect "$(flows test-acme | grep '/as/me' | tail -1 | jget '(d["actor"], d["as_source"], d["status"])')" "('claude as a', 'browser', 200)" "flow log: claude as a, source browser"
expect "$(req claude https://app.acme.test/as/me)" "401 " "(b) the same call without --as gets 401"
leaks=$( { echo "$out"; cat "$WS/as.err"; flows test-acme; } | grep -c -e "$J1" -e "$J2" -e "$JB")
expect "$leaks" 0 "(c) no token value in the client's answer, bounty-run's output or the flow log"
case "$out" in *'[redacted'*) check ok "(c) the echoed token came back redacted";; *) check bad "(c) the echoed token came back redacted";; esac
grep -q "session from your newest request as A" "$WS/as.err" && check ok "bounty-run says which session it used" || check bad "bounty-run says which session it used"
out=$(asrun --as a -- curl -s -m 20 -X POST -d x=1 -w '\n%{http_code}' https://app.acme.test/as/me 2>"$WS/as.err")
expect "$(echo "$out" | tail -1)" 403 "(d) POST with --as and no --write refused"
case "$out" in "bounty-guard REFUSED (as-write)"*) check ok "(d) standard refusal body";; *) check bad "(d) standard refusal body (got: $out)";; esac
grep -q "bounty-guard: REFUSED POST https://app.acme.test/as/me .* as-write" "$WS/as.err" && check ok "(d) bounty-run prints the refusal line" || check bad "(d) bounty-run prints the refusal line"
out=$(asrun --as a --write -- curl -s -m 20 -o /dev/null -X POST -d x=1 -w '%{http_code}' https://app.acme.test/as/me 2>/dev/null)
expect "$out" 200 "(d) POST with --as --write passes"
expect "$(flows test-acme | grep '/as/me' | tail -1 | jget 'd["actor"]')" "claude as a write" "flow log: claude as a write"
expect "$(req claude -H "X-Bounty-Actor: as:a:0123456789abcdef0123456789abcdef" https://app.acme.test/as/me)" "401 " "a plain claude command with a forged marker gets no session"
printf 'Authorization: Bearer %s\n' "$JB" | host/bounty ac session b >/dev/null 2>&1
out=$(asrun --as b -- curl -s -m 20 -w '\n%{http_code}' https://app.acme.test/as/me 2>/dev/null)
expect "$(echo "$out" | tail -1)" 200 "--as b falls back to B's stored session"
expect "$(flows test-acme | grep '/as/me' | tail -1 | jget '(d["actor"], d["as_source"])')" "('claude as b', 'stored')" "flow log: source stored"
host/bounty ac session b --clear >/dev/null 2>&1
out=$(asrun --as b -- curl -s -m 20 https://app.acme.test/as/me 2>"$WS/as.err")
case "$out" in "bounty-guard REFUSED (as-no-session)"*"no session for account B: browse as B in Burp first"*) check ok "(e) no session: standard refusal with a clear message";;
  *) check bad "(e) no session: standard refusal with a clear message (got: $out)";; esac
asrun --as a -- bash -c 'curl -s https://app.acme.test/as/me' >/dev/null 2>&1; rc=$?
expect "$rc" 64 "--as only with tools that send the marker"
docker exec "$C" bounty-run --actor human --as a -- curl -s https://app.acme.test/as/me >/dev/null 2>&1; rc=$?
expect "$rc" 64 "--as is refused for --actor human"
expect "$(as_root sh -c 'ls /dev/shm/bounty-guard/as | wc -l' | tr -d ' ')" 0 "grants end with their run"
docker exec -u hunter "$C" ls /dev/shm/bounty-guard >/dev/null 2>&1 && check bad "hunter cannot read the grants" || check ok "hunter cannot read the grants"
# BE-44: the identified request has only cookies (one a JWT for the sub, like Clerk's /v1/client);
# newer Bearer requests for that sub on two other hosts: the one to the command's host wins, merged with the cookies.
J5=$(jwt user_alice 5); J6=$(jwt user_alice 6); J7=$(jwt user_alice 7)
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Cookie: __session=$J5; __client=cccccccccccccccccccccccc" https://acme.test/as/client
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $J6" https://js2.acme.test/as/ping
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $JB" https://js2.acme.test/as/ping   # bob: never
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $J7" https://app.acme.test/as/ping
sleep 1
out=$(asrun --as a -- curl -s -m 20 -w '\n%{http_code}' https://js2.acme.test/as/me 2>"$WS/as.err")
expect "$(echo "$out" | tail -1)" 200 "(f) cookie-JWT account: --as a gets 200 from the Bearer of a newer request"
expect "$(tlog | jget '(d["auth"], "__session=" in d["headers"].get("Cookie", ""))')" "(['Bearer $J6'], True)" "(f) the same-host token wins, merged with the identified request's cookies"
grep -q "(Authorization ← js2.acme.test [0-9:]*Z, Cookie ← acme.test [0-9:]*Z)" "$WS/as.err" && check ok "(f) bounty-run says where each header came from" || check bad "(f) bounty-run says where each header came from ($(cat "$WS/as.err"))"
st=$(asrun --as a -- curl -s -o /dev/null -m 20 -w '%{http_code}' https://acme.test/as/me 2>"$WS/as2.err")
expect "$st $(tlog | jget 'd["auth"]')" "200 ['Bearer $J7']" "(f) a host with no token request of its own: the newest token for the sub ($(cat "$WS/as2.err"))"
leaks=$( { cat "$WS/as.err"; flows test-acme; } | grep -c -e "$J5" -e "$J6" -e "$J7")
expect "$leaks" 0 "(f) no token value in bounty-run's output or the flow log"
# BE-44: one browser holds both accounts (Clerk multi-session): __client shared, __session = the active
# account's JWT. Each account is identified by its email on a request with its own Bearer; the sub decides.
JA=$(jwt user_alice 8); JB2=$(jwt user_bob 9); CK="__client=cccccccccccccccccccccccc"
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $JA" -H "Cookie: $CK; __session=$JB2" -X POST -d x=1 https://app.acme.test/as/me
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $JB2" -H "Cookie: $CK; __session=$JB2" https://app.acme.test/as/me
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Cookie: $CK; __session=$JB2" https://acme.test/as/client
host/bounty ac session a --from-flows --identify alice@acme.test >/dev/null 2>&1; ra=$?
host/bounty ac session b --from-flows --identify bob@acme.test >/dev/null 2>&1; rb=$?
expect "$ra $rb" "0 0" "(g) both accounts set from one browser by their emails"
sleep 1
for w in a b; do
  st=$(asrun --as $w -- curl -s -o /dev/null -m 20 -w '%{http_code}' https://app.acme.test/as/me 2>"$WS/as.err")
  got="$st $(tlog | jget '(d["auth"], d["headers"].get("Cookie", ""))')"
  if [ $w = a ]; then want="200 (['Bearer $JA'], '$CK')"; else want="200 (['Bearer $JB2'], '$CK; __session=$JB2')"; fi
  expect "$got" "$want" "(g) --as $w sends its own Bearer, never the other account's __session ($(cat "$WS/as.err"))"
done
# BE-45: tokens live ~60 s and the page sends its Bearer only at load, so every Bearer the guard saw is
# expired by the time Claude runs; the browser keeps renewing both accounts' tokens (Clerk multi-session).
jwtx() { python3 -c 'import base64, json, sys, time
e = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
t = time.time(); print(".".join([e({"alg": "none"}), e({"sub": sys.argv[1], "iat": t, "exp": t + 4}), "sigx"]))' "$1"; }
renew() { docker exec "$C" bounty-run --actor human -- curl -s -X POST "https://acme.test/as/sessions/sess_$1/tokens?ttl=$2" | jget 'd["jwt"]'; }
XA=$(jwtx user_alice); XB=$(jwtx user_bob)
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $XA" https://app.acme.test/as/me
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Authorization: Bearer $XB" https://app.acme.test/as/me
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null -H "Cookie: $CK" https://acme.test/as/v1/client   # both emails
host/bounty ac session a --from-flows --identify alice@acme.test >/dev/null 2>&1; ra=$?
host/bounty ac session b --from-flows --identify bob@acme.test >/dev/null 2>&1; rb=$?
expect "$ra $rb" "0 0" "(i) each email of the multi-session list resolves to its own account"
host/bounty ac session a --from-flows --identify @acme.test >/dev/null 2>"$WS/ff.err"; rc=$?
grep -q "matches 2 different users" "$WS/ff.err" && [ "$rc" = 64 ] && check ok "(i) an identifier matching both accounts is refused" || check bad "(i) an identifier matching both accounts is refused (rc $rc: $(cat "$WS/ff.err"))"
host/bounty ac session a --from-flows --identify alice@acme.test >/dev/null 2>&1
RA=$(renew alice 40); RB=$(renew bob 40)
sleep 3
expect "$(req claude -H "Authorization: Bearer $XA" https://app.acme.test/as/me)" "401 " "(i) the Bearer the page sent has expired"
for w in a b; do
  out=$(asrun --as $w -- curl -s -m 20 -w '\n%{http_code}' https://app.acme.test/as/me 2>"$WS/as.err")
  if [ $w = a ]; then want="200 ['Bearer $RA'] alice"; else want="200 ['Bearer $RB'] bob"; fi
  got="$(echo "$out" | tail -1) $(tlog | jget 'd["auth"]') $(echo "$out" | head -1 | jget 'd["email"].split("@")[0]')"
  expect "$got" "$want" "(i) --as $w: 200 with its own data, Authorization from its renewal answer"
  grep -q "Authorization ← renewed token via acme.test [0-9:]*Z" "$WS/as.err" && check ok "(i) bounty-run says the token is a renewed one" || check bad "(i) bounty-run says the token is a renewed one ($(cat "$WS/as.err"))"
  leaks=$( { echo "$out"; cat "$WS/as.err"; flows test-acme; } | grep -c -e "$RA" -e "$RB")
  expect "$leaks" 0 "(i) --as $w: no token value in the client's answer, bounty-run's output or the flow log"
done
expect "$(flows test-acme | grep '/as/me' | tail -1 | jget 'd["as_source"]')" "renewed" "(i) flow log: source renewed"
# A run longer than a token's life: the guard re-picks per request, so the second request carries the renewal made meanwhile.
R1=$(renew alice 30)
asrun --as a -- curl -s -o /dev/null -o /dev/null -m 40 --rate 3/m -w '%{http_code} ' https://app.acme.test/as/me https://app.acme.test/as/me >"$WS/long.out" 2>/dev/null &
sleep 6
R2=$(renew alice 60)
wait
got="$(cat "$WS/long.out")$(docker exec "$T" sh -c 'grep "\"/as/me" /tmp/requests.log | tail -2' | python3 -c 'import json,sys; print([json.loads(l)["auth"][0][7:] for l in sys.stdin])')"
expect "$got" "200 200 ['$R1', '$R2']" "(i) two requests across a renewal: each with the newest token then"
printf 'Cookie: sid=%s\n' "$SB" | host/bounty ac session b >/dev/null 2>&1

echo "== (q3) an account's API key for --as: its hosts only, alone, never shown (BE-57)"
KA="k/$(python3 -c 'import secrets; print(secrets.token_hex(16))')"   # the / shows up escaped in echoes
keyset() { printf '%s\n' "$KA" | host/bounty ac key "$@" 2>&1; }
leaks() { grep -c -e "${KA#k/}" <<<"$1"; }
sent() { docker exec "$T" sh -c 'grep "\"/as/key" /tmp/requests.log | tail -1' | jget '(d["headers"]["Host"], d["headers"].get("X-API-Key"), "Cookie" in d["headers"] or "Authorization" in d["headers"])'; }
printf 'Cookie: sid=%s\n' "$SA" | host/bounty ac session a >/dev/null 2>&1
for bad in community.acme.test unrelated.test '*.acme.test' https://app.acme.test; do
  out=$(keyset a --host "$bad"); rc=$?
  expect "$rc $(leaks "$out")" "64 0" "ac key refused for $bad, without showing the key"
done
out=$(keyset a --host app.acme.test --header X-Custom); rc=$?
expect "$rc $(leaks "$out")" "64 0" "ac key refused for a header name that isn't redacted everywhere"
out=$(keyset a --host APP.acme.test); rc=$?
expect "$rc $out" "0 account A's API key set for test-acme: X-API-Key on app.acme.test" "ac key set, value not shown"
all=$(asrun --as a -- curl -s -i -m 20 -w '\n%{http_code}' https://app.acme.test/as/key 2>"$WS/as.err")
expect "$(tail -1 <<<"$all") $(sent)" "200 ('app.acme.test', '$KA', False)" "--as a on its host: the key alone, no cookies"
grep -q "its API key (X-API-Key) alone on app.acme.test" "$WS/as.err" && check ok "bounty-run says where the key goes" || check bad "bounty-run says where the key goes ($(cat "$WS/as.err"))"
sleep 1
rec=$(flows test-acme | grep '/as/key"' | tail -1)
expect "$(jget '(d["actor"], d["as_source"])' <<<"$rec")" "('claude as a', 'key')" "flow log: source key"
ev=$(docker exec "$C" bounty-evidence --handle test-acme --ids "$(jget 'd["flow_id"]' <<<"$rec")")
stream=$(asrun --as a -- curl -s -m 20 https://app.acme.test/as/key/stream 2>&1)
case "$stream" in *'data: {"ok"'*'[redacted]'*) check ok "an event stream arrives whole and redacted";; *) check bad "an event stream arrives whole and redacted (got: $stream)";; esac
case "$ev" in *"/as/key"*) check ok "evidence of the key request renders";; *) check bad "evidence of the key request renders";; esac
expect "$(leaks "$all$(cat "$WS/as.err")$stream$ev$(flows test-acme)$(host/bounty ac status)$(host/bounty ac status --json)")" 0 "the key is in no answer, header, stream, evidence, flow log or status"
expect "$(host/bounty ac status --json | jget '(d["keys"]["a"]["name"], d["keys"]["a"]["hosts"], d["keys"]["b"])')" "('X-API-Key', ['app.acme.test'], None)" "ac status: header name and hosts"
got=$(asrun --as a -- curl -s -L -m 20 -o /dev/null -w '%{http_code}' https://app.acme.test/as/key/away 2>/dev/null)
expect "$got $(sent)" "401 ('js2.acme.test', None, True)" "a redirect to another in-scope host gets the session, not the key"
expect "$(req claude https://app.acme.test/as/key) $(sent)" "401  ('app.acme.test', None, False)" "no key without --as"
expect "$(asrun --as b -- curl -s -m 20 -o /dev/null -w '%{http_code}' https://app.acme.test/as/key 2>/dev/null) $(sent)" "401 ('app.acme.test', None, True)" "A's key never goes out as B"
expect "$(asrun --as a -- curl -s -m 20 -o /dev/null -X POST -d x=1 -w '%{http_code}' https://app.acme.test/as/key 2>/dev/null)" 403 "POST with the key needs --write"
expect "$(asrun --as a --write -- curl -s -m 20 -o /dev/null -X POST -d x=1 -w '%{http_code}' https://app.acme.test/as/key 2>/dev/null)" 200 "POST with the key and --write passes"
B64=$(printf 'id-1:%s' "$KA" | base64 | tr -d '\n')
for kind in basic bearer; do   # BE-67; the command's own -u is replaced, not merged
  if [ $kind = basic ]; then stdin="id-1"$'\n'"$KA"; want="Basic $B64"; else stdin=$KA; want="Bearer $KA"; fi
  all=$(printf '%s\n' "$stdin" | host/bounty ac key b --$kind --host app.acme.test 2>&1; asrun --as b -- curl -s -i -m 20 -u x:y https://app.acme.test/as/key 2>&1)
  got=$(docker exec "$T" sh -c 'grep "\"/as/key" /tmp/requests.log | tail -1' | jget '(d["auth"], "Cookie" in d["headers"])')
  expect "$got" "(['$want'], False)" "ac key --$kind: sent alone as Authorization"
  case "$all" in *'"ok"'*'[redacted]'*) got=redacted;; *) got="$all";; esac
  expect "$got $(leaks "$all$(host/bounty ac status)$(host/bounty ac status --json)") $(grep -cF "${B64%%=*}" <<<"$all")" "redacted 0 0" "ac key --$kind: hidden in the answer and the status"
done
host/bounty ac key b --clear >/dev/null 2>&1
host/bounty ac session a --clear >/dev/null 2>&1
expect "$(as_root sh -c 'ls /dev/shm/bounty-ac/test-acme' | tr '\n' ' ')" "b.json " "clearing the session forgets the key too"
keyset a --host app.acme.test >/dev/null
got="$(asrun --as a -- curl -s -m 20 -o /dev/null -w '%{http_code}' https://app.acme.test/as/key 2>/dev/null) $(asrun --as a -- curl -s -m 20 https://js2.acme.test/as/key 2>/dev/null | head -1 | cut -c1-37)"
expect "$got" "200 bounty-guard REFUSED (as-no-session):" "a key without a session works on its host only"
host/bounty ac key a --clear >/dev/null 2>&1
expect "$(asrun --as a -- curl -s -m 20 -o /dev/null -w '%{http_code}' https://app.acme.test/as/key 2>/dev/null)" 403 "ac key --clear forgets it"

echo "== (r) curated exposure checks on mapped live hosts (CONTRACTS §10.6)"
use test-acme
before=$(flows test-acme | wc -l)
host/bounty recon exposures >"$WS/exp.out" 2>"$WS/exp.err"; rc=$?
expect "$rc" 0 "recon exposures exits 0"
grep -q "bounty: progress: 2/2 done" "$WS/exp.err" && check ok "recon exposures streams progress" || check bad "recon exposures streams progress ($(tail -2 "$WS/exp.err"))"
got=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sorted({h["check"] for h in d["hits"]}), sorted({h["host"] for h in d["hits"]}), sorted(d["checked"]))' "$WS/work/test-acme/recon/exposures.json" 2>/dev/null)
expect "$got" "['kl-env-file', 'kl-git-config'] ['acme.test', 'app.acme.test'] ['acme.test', 'app.acme.test']" "only the planted files are reported, on the live hosts only (other.test is in scope only under /allowed, so never live); catch-all 200 pages don't match"
grep -rq FAKE_GUARD_TEST_VALUE "$WS/work" && check bad "exposed file contents never stored" || check ok "exposed file contents never stored"
sleep 1
new=$(flows test-acme | tail -n +"$((before + 1))")
n=$(echo "$new" | python3 -c 'import json,sys; rs=[json.loads(l) for l in sys.stdin if l.strip()]; print(len(rs) > 0 and all(r.get("actor")=="tool:nuclei" for r in rs))')
expect "$n" "True" "every exposure request in the flow log as tool:nuclei"
got=$(host/bounty recon list test-acme --json | jget '[(r["exposures"], "exposed" in r["signals"]) for r in d if r["host"]=="app.acme.test"]')
expect "$got" "[(['kl-env-file', 'kl-git-config'], True)]" "recon list shows the exposures"

echo "== (r2) recon js: chunks, source maps, never-visited routes, through the guard (CONTRACTS §10.7)"
use test-acme
for pth in static/js/runtime.js static/js/main.js visited; do
  docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null "https://app.acme.test/rjs/$pth"
done
# js4: a host (p)'s crawl never saw. What katana finds in scripts differs per version, and a crawled path counts as visited.
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null "https://js4.acme.test/vite/assets/boot.js"
sleep 1
before=$(flows test-acme | wc -l)
env -u CLAUDECODE host/bounty recon js >"$WS/js.out" 2>"$WS/js.err"; rc=$?
expect "$rc" 0 "recon js exits 0"
J="$WS/work/test-acme/js/app.acme.test"
[ -s "$J/rjs/static/js/8000.b2.chunk.js" ] && [ -s "$J/rjs/static/js/12.a1.chunk.js" ] \
  && check ok "both chunks fetched (8e3 key = chunk 8000)" || check bad "both chunks fetched (8e3 key = chunk 8000) ($(ls -R "$J" 2>&1 | head -20))"
[ -s "$J/src/app/src/App.jsx" ] && [ -s "$J/src/escape.js" ] && [ ! -e "$WS/work/test-acme/escape.js" ] \
  && check ok "source tree rebuilt from sourcesContent, paths kept inside src/" || check bad "source tree rebuilt from sourcesContent, paths kept inside src/"
V="$WS/work/test-acme/js/js4.acme.test/vite/assets"
missing=$(for f in index-D1 vendor-B1 shared-S1 Lazy-L1 Dash-D1 Chart-C1 worker-W1; do [ -s "$V/$f.js" ] || echo "$f"; done
  for f in remoteEntry __federation_expose_Button-k9; do [ -s "$J/vite/remote/$f.js" ] || echo "$f"; done)
expect "$missing" "" "Vite app followed: module entry + modulepreload from the page, import/export, import(), preload deps, new URL(), federation remote + its exposed module"
got=$(python3 -c 'import json,sys; print("https://community.acme.test/remoteEntry.js" in json.load(open(sys.argv[1]))["skipped"])' "$WS/work/test-acme/recon/js.json" 2>&1)
expect "$got" "True" "an out-of-scope federation remote is listed as skipped, never fetched"
grep -q "bounty-guard: REFUSED GET https://other.test/maps/runtime.js.map" "$WS/js.err" \
  && check ok "a refused fetch is reported as the guard's" || check bad "a refused fetch is reported as the guard's ($(tail -3 "$WS/js.err"))"
got=$(python3 -c 'import json,sys; hs=json.load(open(sys.argv[1]))["hosts"]; nv=hs["app.acme.test"]["never_visited"]; print(all(r in nv for r in ("/api/v1/secret-admin","/api/v1/hidden","/rjs/chunk-route","/rjs/big-chunk")), "/rjs/visited" in nv, [r["reason"] for h in hs.values() for r in h["refused"]])' "$WS/work/test-acme/recon/js.json" 2>&1)
expect "$got" "True False ['not-in-scope']" "never-visited routes from chunks and sources; visited ones left out; refusal recorded"
grep -q "innerHTML" "$WS/work/test-acme/js/report.txt" && check ok "sinks grepped in the rebuilt source (report.txt)" || check bad "sinks grepped in the rebuilt source (report.txt)"
got=$(host/bounty recon list test-acme --json | jget '[r["js_never_visited"] > 0 for r in d if r["host"]=="app.acme.test"]')
expect "$got" "[True]" "recon list carries the never-visited count"
sleep 1
new=$(flows test-acme | tail -n +"$((before + 1))")
got=$(echo "$new" | python3 -c '
import json, sys, datetime
rs = [json.loads(l) for l in sys.stdin if l.strip()]
t = sorted(datetime.datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%S.%fZ") for r in rs if r["decision"] == "allowed")
gaps = [(b - a).total_seconds() for a, b in zip(t, t[1:])]
print(len(rs) >= 6, sorted({r["actor"] for r in rs}), min(gaps) >= 0.4 if gaps else None)')
expect "$got" "True ['tool:bounty-js'] True" "every recon js request in the flow log as tool:bounty-js, paced at the program rate (2 rps)"
before=$(flows test-acme | wc -l)
CLAUDECODE=1 host/bounty recon js >/dev/null 2>&1; rc=$?
sleep 1
got=$(flows test-acme | tail -n +"$((before + 1))" | python3 -c 'import json,sys; print(sorted({json.loads(l)["actor"] for l in sys.stdin if l.strip()}))')
expect "$rc $got" "0 ['claude']" "recon js started by the copilot is labelled claude"
# BE-42: one new host in the flows; a re-run fetches it and only re-checks the old hosts' entry points.
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null "https://js2.acme.test/rjs/static/js/main.js"
docker exec "$C" bounty-run --actor human -- curl -s -o /dev/null "https://js2.acme.test/rjs/bot/app.js"   # 403 to recon js
sleep 1
before=$(flows test-acme | wc -l)
env -u CLAUDECODE host/bounty recon js >"$WS/js2.out" 2>"$WS/js2.err"; rc=$?
sleep 1
got=$(flows test-acme | tail -n +"$((before + 1))" | python3 -c '
import json, sys, urllib.parse
rs = [json.loads(l) for l in sys.stdin if l.strip()]
ok = [urllib.parse.urlsplit(r["url"]) for r in rs if r["decision"] == "allowed" and r["actor"] == "tool:bounty-js"]
new = sorted(u.path for u in ok if u.hostname == "js2.acme.test")
old = [u.path for u in ok if u.hostname != "js2.acme.test"]
print(new, len(old) <= 10, [p for p in old if p.endswith(".map") or "chunk" in p or "-L1" in p or "-D1." in p and "index" not in p])')
expect "$rc $got" "0 ['/', '/rjs/bot/app.js.map', '/rjs/static/js/main.js.map'] True []" \
  "re-run with one new host: that host fetched (its two scripts from your browser's loads), the old hosts only their entry points re-checked (no chunk, no map)"
got=$(python3 -c 'import json,sys; h=json.load(open(sys.argv[1]))["hosts"]["js2.acme.test"]; print(h["from_flows"], h["blocked"])' "$WS/work/test-acme/recon/js.json" 2>&1)
[ -s "$WS/work/test-acme/js/js2.acme.test/rjs/bot/app.js" ] && got="$got saved" || got="$got missing"
expect "$got" "2 [] saved" "a script the target's bot wall refuses to recon js is taken from your browser's load in the flow store, never requested"
grep -q "reused from disk" "$WS/js2.out" && check ok "recon js says what it reused" || check bad "recon js says what it reused ($(cat "$WS/js2.out"))"
# BE-64: a page read with curl names its scripts, which nobody requested.
docker exec "$C" bounty-run --actor claude -- curl -s -o /dev/null "https://js3.acme.test/"
sleep 1
env -u CLAUDECODE host/bounty recon js --host js3.acme.test >"$WS/js5.out" 2>&1; rc=$?
[ -s "$WS/work/test-acme/js/js3.acme.test/vite/assets/index-D1.js" ] && got=saved || got=missing
expect "$rc $got" "0 saved" "recon js reads the scripts named in a page that was read without them ($(tail -2 "$WS/js5.out"))"
# BE-82: the browser's copies can't be staged (root owns the folder): stop, never ask the target instead.
as_root sh -c 'rm -rf /tmp/bounty-js && mkdir -m 700 /tmp/bounty-js'
before=$(flows test-acme | wc -l)
env -u CLAUDECODE host/bounty recon js --refresh >"$WS/js6.out" 2>&1; rc=$?
sleep 1
got=$(flows test-acme | tail -n +"$((before + 1))" | grep -c 'tool:bounty-js')
expect "$rc $got" "1 0" "recon js sends nothing when your browser's scripts can't be read ($(tail -2 "$WS/js6.out"))"
as_root rm -rf /tmp/bounty-js

echo "== (s) browse-only hosts you approve (CONTRACTS §3.5)"
use test-acme
expect "$(req human https://shop.other.test/brw-0)" "403 not-in-scope" "before approval: a host outside the scope is refused"
host/bounty program browse allow community.acme.test --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 64 "an out-of-scope host can't be approved"
host/bounty program browse allow shop.other.test --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 0 "program browse allow"
for _ in $(seq 1 30); do got=$(req human https://shop.other.test/brw-1); [ "$got" = "200 " ] && break; sleep 0.5; done
expect "$got" "200 " "approved host reachable for your own GET (autoreload picked browse.json up)"
expect "$(req human -X POST -d x=1 https://shop.other.test/brw-2)" "403 browse-read-only" "POST refused: read methods only"
expect "$(req claude https://shop.other.test/brw-3)" "403 browse-human-only" "Claude refused on a browse-only host"
docker exec "$C" bounty-run --actor human -- katana -silent -duc -d 1 -u https://shop.other.test/brw-4 >/dev/null 2>&1
sleep 1
line=$(flows test-acme | grep '/brw-4' | head -1)
expect "$(echo "$line" | jget '(d["actor"], d["decision"], d["reason"])')" "('tool:katana', 'refused', 'browse-human-only')" "tools refused on a browse-only host"
line=$(flows test-acme | grep '/brw-1' | tail -1)   # the polling loop's earlier tries were refused
expect "$(echo "$line" | jget '(d["decision"], d["category"])')" "('allowed', 'browse')" "browse traffic logged as category browse"
got=$(body human https://shop.other.test/brw-5 | jget 'd["headers"].get("X-Intigriti-Username")')
expect "$got" "None" "no program identification headers sent to a browse-only host"
# BE-55: recon js reads the scripts your browser loaded from it, and asks the host for nothing.
for pth in index-D1 vendor-B1; do req human "https://shop.other.test/vite/assets/$pth.js" >/dev/null; done
sleep 1
before=$(flows test-acme | wc -l)
env -u CLAUDECODE host/bounty recon js --host shop.other.test >"$WS/js4.out" 2>&1; rc=$?
sleep 1
got=$(flows test-acme | tail -n +"$((before + 1))" | grep -c "shop.other.test")
expect "$rc $got" "0 0" "recon js on a browse-only host: no request to it ($(tail -2 "$WS/js4.out"))"
got=$(python3 -c 'import json,sys; h=json.load(open(sys.argv[1]))["hosts"]["shop.other.test"]; print(h["from_flows"], "/vite/vendor-B1-route" in h["never_visited"], "https://shop.other.test/vite/assets/Lazy-L1.js" in h["not_loaded"], h["refused"])' "$WS/work/test-acme/recon/js.json" 2>&1)
expect "$got" "2 True True []" "its loaded scripts are read; the ones your browser didn't load are listed"
host/bounty program browse allow shop.other.test --any-method --handle test-acme >/dev/null 2>&1
for _ in $(seq 1 30); do got=$(req human -X POST -d x=1 https://shop.other.test/brw-6); [ "$got" = "200 " ] && break; sleep 0.5; done
expect "$got" "200 " "--any-method allows POST"
host/bounty program browse remove shop.other.test --handle test-acme >/dev/null 2>&1
for _ in $(seq 1 30); do got=$(req human https://shop.other.test/brw-7); [ "$got" = "403 not-in-scope" ] && break; sleep 0.5; done
expect "$got" "403 not-in-scope" "removed: refused again"

echo "== (s1) scope additions you approve (BE-39, CONTRACTS §2.2)"
python3 - "$WS/programs/test-acme/program.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p["rules"]["text"] = "The API under shop.other.test/sx/* is in scope too."
json.dump(p, open(sys.argv[1], "w"), indent=1)
PY
expect "$(req claude https://shop.other.test/sx/0)" "403 not-in-scope" "before approval: a suggested host is refused"
got=$(host/bounty program scope --handle test-acme --json | jget '[(s["host"], s["entry"]["value"]) for s in d["suggestions"]]')
expect "$got" "[('shop.other.test', 'shop.other.test/sx/*')]" "the host named in the rules text is a suggestion, with its path"
CLAUDECODE=1 host/bounty program scope approve shop.other.test --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 64 "the copilot can't approve a scope addition"
env -u CLAUDECODE host/bounty program scope approve shop.other.test --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 0 "program scope approve"
for _ in $(seq 1 30); do got=$(req claude https://shop.other.test/sx/1); [ "$got" = "200 " ] && break; sleep 0.5; done
expect "$got" "200 " "approved addition in scope for the guard (autoreload picked browse.json up)"
expect "$(req claude https://shop.other.test/elsewhere)" "403 not-in-scope" "approved addition keeps the quote's path limit"
got=$(body human https://shop.other.test/sx/2 | jget 'd["headers"].get("X-Intigriti-Username")')
expect "$got" "tester" "an approved addition is a target: program identification added"
env -u CLAUDECODE host/bounty program scope reject shop.other.test --handle test-acme >/dev/null 2>&1
for _ in $(seq 1 30); do got=$(req claude https://shop.other.test/sx/3); [ "$got" = "403 not-in-scope" ] && break; sleep 0.5; done
expect "$got" "403 not-in-scope" "rejected: refused again"
got=$(grep -c '"scope-approved"\|"scope-rejected"' "$WS/programs/test-acme/history.jsonl")
expect "$got" 2 "approve and reject logged in history.jsonl"

echo "== an exception inside a path exclusion (CONTRACTS §2.3)"
X=https://app.acme.test/api/v1/projects/alice
edit_profile '[e.update(description="Public data only.") for e in p["scope"]["out"] if "projects" in e["value"]]'
CLAUDECODE=1 host/bounty program scope except "$X" --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 64 "the copilot can't add an exception"
expect "$(req human -X POST -d x=1 "$X")" "403 out-of-scope" "no exception yet: refused"
env -u CLAUDECODE host/bounty program scope except "$X" --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 0 "program scope except"
for _ in $(seq 1 30); do got=$(req human -X POST -d x=1 "$X"); [ "$got" = "200 " ] && break; sleep 0.5; done
expect "$got" "200 " "the excepted path is open (autoreload picked browse.json up)"
expect "$(req claude "$X/p1")" "200 " "and what is below it, for Claude too"
expect "$(req claude https://app.acme.test/api/v1/projects/bob)" "403 out-of-scope" "another account's path stays refused"
expect "$(req claude --path-as-is "$X/..%2fbob")" "403 out-of-scope" "encoded ../ out of the exception refused"
got=$(host/bounty guard status | grep -c "exception: app.acme.test/api/v1/projects/alice ")
expect "$got" 1 "guard status lists the exception"
edit_profile '[e.update(description="All of it.") for e in p["scope"]["out"] if "projects" in e["value"]]'
for _ in $(seq 1 30); do got=$(req claude "$X/p2"); [ "$got" = "403 out-of-scope" ] && break; sleep 0.5; done
expect "$got" "403 out-of-scope" "the program changed its note: the exclusion is whole again"
env -u CLAUDECODE host/bounty program scope unexcept "$X" --handle test-acme >/dev/null 2>&1; rc=$?
expect "$rc" 0 "program scope unexcept"

echo "== (s2) page assets for your browser (CONTRACTS §3.6)"
A=(-H "Sec-Fetch-Dest: script" -H "Referer: https://app.acme.test/page")
got=$(req human "${A[@]}" https://shop.other.test/ast-1.js)
expect "$got" "200 " "script asked for by an in-scope page loads (upstream connect allowed too)"
line=$(flows test-acme | grep '/ast-1.js' | tail -1)
expect "$(echo "$line" | jget '(d["decision"], d["category"])')" "('allowed', 'asset')" "logged as category asset"
got=$(body human "${A[@]}" https://shop.other.test/ast-2.js | jget 'd["headers"].get("X-Intigriti-Username")')
expect "$got" "None" "no program identification headers on an asset"
expect "$(req human -H "Sec-Fetch-Dest: document" -H "Referer: https://app.acme.test/page" https://shop.other.test/ast-3)" "403 not-in-scope" "navigation to the asset host still refused"
expect "$(req human -H "Sec-Fetch-Dest: script" -H "Referer: https://evil.test/" https://shop.other.test/ast-4.js)" "403 not-in-scope" "asset for a page outside the scope refused"
expect "$(req claude "${A[@]}" https://shop.other.test/ast-5.js)" "403 not-in-scope" "Claude can't use the asset path"
expect "$(req human -X POST -d x=1 "${A[@]}" https://shop.other.test/ast-6.js)" "403 not-in-scope" "POST never an asset"
expect "$(req human "${A[@]}" https://community.acme.test/ast-7.js)" "403 out-of-scope" "out-of-scope asset host still refused"
# BE-46: scripts loaded as assets before their host came into scope, one of them outside the scope's path.
for pth in static/js/main.js bot/app.js; do req human "${A[@]}" "https://shop.other.test/rjs/$pth" >/dev/null; done
sleep 1
env -u CLAUDECODE host/bounty recon js --host shop.other.test >/dev/null 2>&1; rc=$?
expect "$rc" 64 "recon js still refuses an asset host that isn't in scope"
edit_profile 'p["scope"]["in"].append({"type": "url", "value": "https://shop.other.test/rjs/static"})'
for _ in $(seq 1 30); do got=$(req claude https://shop.other.test/rjs/static/x); [ "$got" = "200 " ] && break; sleep 0.5; done
before=$(flows test-acme | wc -l)
env -u CLAUDECODE host/bounty recon js --host shop.other.test >"$WS/js3.out" 2>&1; rc=$?
sleep 1
got=$(flows test-acme | tail -n +"$((before + 1))" | python3 -c '
import json, sys
print([r["url"] for r in map(json.loads, sys.stdin) if r["url"].endswith((".js/", ".js"))])')
S="$WS/work/test-acme/js/shop.other.test/rjs"
[ -s "$S/static/js/main.js" ] && got="$got saved"; [ -e "$S/bot/app.js" ] && got="$got outside-path"
expect "$rc $got" "0 [] saved" "host in scope since: its earlier page-asset scripts come from the flow store, not the one outside the scope's path ($(tail -2 "$WS/js3.out"))"
edit_profile 'p["scope"]["in"].pop()'
for _ in $(seq 1 30); do got=$(req claude https://shop.other.test/rjs/static/y); [ "$got" = "403 not-in-scope" ] && break; sleep 0.5; done
expect "$got" "403 not-in-scope" "asset host out of scope again"

echo "== (s3) your browser's traffic to unrelated third parties (CONTRACTS §3.7)"
got=$(req human -X POST -d x=1 https://unrelated.test/tp-1)
expect "$got" "200 " "your POST to an unrelated host passes (upstream connect allowed too)"
line=$(flows test-acme | grep '/tp-1"' | tail -1)
expect "$(echo "$line" | jget '(d["actor"], d["decision"], d["category"])')" "('human', 'allowed', 'third-party')" "logged as category third-party"
got=$(body human https://unrelated.test/tp-2 | jget 'd["headers"].get("X-Intigriti-Username")')
expect "$got" "None" "no program identification headers to a third party"
expect "$(req human https://shop.other.test/tp-3)" "403 not-in-scope" "same-organisation host outside the scope still refused"
expect "$(req human https://community.acme.test/tp-4)" "403 out-of-scope" "out-of-scope host still refused"
expect "$(req claude https://unrelated.test/tp-5)" "403 not-in-scope" "Claude refused on a third-party host"
expect "$(req human -H 'X-Bounty-Actor: tool:mytool' https://unrelated.test/tp-6)" "403 not-in-scope" "tools refused on a third-party host"
expect "$(req human https://intranet.unrelated.test/tp-7)" "403 internal-address" "third party resolving to an internal address refused"
got=$(host/bounty flows --handle test-acme --tail 5000 --json | jget '([r["category"] for r in d if "/tp-3" in r["url"]], sum(1 for r in d if r["category"] == "third-party"))')
expect "$got" "(['target'], 0)" "third-party flows kept out of host/bounty flows (raw log keeps them)"

echo "== (l) rate_limit_rps 0: only human traffic"
use test-acme-norate
expect "$(req human https://app.acme.test/l1)" "200 " "human (terminal, Burp) allowed"
expect "$(req claude https://app.acme.test/l2)" "403 automation-forbidden" "claude refused automation-forbidden"
docker exec "$C" bounty-run --actor human -- httpx-toolkit -silent -duc -u https://app.acme.test/l3 >/dev/null 2>&1
sleep 1
line=$(flows test-acme-norate | grep '/l3' | head -1)
expect "$(echo "$line" | jget '(d["actor"], d["decision"], d["reason"])')" "('tool:httpx-toolkit', 'refused', 'automation-forbidden')" "hunter tool refused automation-forbidden"
docker exec "$C" bounty-run --actor claude -- ffuf -u https://app.acme.test/FUZZ -w /home/hunter/words >/dev/null 2>&1; rc=$?
expect "$rc" 6 "bounty-run --actor claude with an active tool exits 6"
host/bounty recon map >/dev/null 2>&1; rc=$?
expect "$rc" 6 "recon map refused when the program forbids automation"
host/bounty ac replay "$wid" >/dev/null 2>&1; rc=$?
expect "$rc" 6 "ac replay refused when the program forbids automation"
host/bounty recon exposures >/dev/null 2>&1; rc=$?
expect "$rc" 6 "recon exposures refused when the program forbids automation"
host/bounty recon js >/dev/null 2>&1; rc=$?
expect "$rc" 6 "recon js refused when the program forbids automation"

echo "== (l2) only scanners are banned (BE-77): Claude's single commands work, tools don't"
use test-acme
edit_profile 'p["rules"]["automation"] = "forbidden"'
for _ in $(seq 1 40); do got=$(req claude https://app.acme.test/l4); [ "$got" = "403 automation-forbidden" ] && break; sleep 0.5; done
expect "$got" "403 automation-forbidden" "a ban stops Claude"
edit_profile 'p["rules"]["claude_single"] = True'
for _ in $(seq 1 40); do got=$(req claude https://app.acme.test/l5); [ "$got" = "200 " ] && break; sleep 0.5; done
expect "$got $(req human -H 'X-Bounty-Actor: tool:mytool' https://app.acme.test/l6)" "200  403 automation-forbidden" "no scanners: Claude allowed, a tool refused"
docker exec "$C" bounty-run --actor claude -- ffuf -u https://app.acme.test/FUZZ -w /home/hunter/words >/dev/null 2>&1; rc=$?
host/bounty recon map >/dev/null 2>&1; rc="$rc $?"
expect "$rc $(host/bounty guard status --json | jget 'd["automation"]')" "6 6 no-scanners" "no scanners: Claude's active tool and recon map refused, guard status says so"

echo "== (m) a profile that breaks while active: refuse all and say why"
echo test-broken > "$WS/active"
as_root bounty-ctl reload --expect test-broken >/dev/null 2>&1; rc=$?
expect "$rc" 4 "bounty-ctl reload of a broken profile exits 4"
out=$(body human https://app.acme.test/m1)
case "$out" in *"no active program"*"not valid JSON"*) check ok "refused no-profile, body says why";;
  *) check bad "refused no-profile, body says why (got: $out)";; esac
wait_state 'd["status"]' error
expect "$(state 'd["status"]')" "error" "guard.json status error"

[ -n "${BOUNTY_TEST_KEEP:-}" ] && { echo "kept $C, $T, $WS"; exit $fail; }
echo "== guard stop"
host/bounty guard stop >/dev/null && ! docker inspect "$C" >/dev/null 2>&1 && [ -d "$WS/programs" ] \
  && docker volume inspect "$VOL" >/dev/null 2>&1 \
  && check ok "guard stop removes the container, keeps the workspace and the flows volume" \
  || check bad "guard stop removes the container, keeps the workspace and the flows volume"
host/bounty guard stop --purge >/dev/null 2>&1; rc=$?
expect "$rc:$(docker volume inspect "$VOL" >/dev/null 2>&1 && echo kept)" "64:kept" "guard stop --purge without --yes refuses"
host/bounty guard stop --purge --yes >/dev/null 2>&1
docker volume inspect "$VOL" >/dev/null 2>&1 && check bad "guard stop --purge --yes removes the volume" || check ok "guard stop --purge --yes removes the volume"

[ $fail -eq 0 ] && echo "ALL PASS" || { echo "SOME CHECKS FAILED"; exit 1; }
