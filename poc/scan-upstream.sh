#!/usr/bin/env bash
# Run the real openshift/tls-scanner (in a container, with its own testssl.sh)
# against the PoC endpoints, and show how it classifies each one.
#
#   ./scan-upstream.sh            clone+build if needed, then scan
#   ./scan-upstream.sh rebuild    force a rebuild of the scanner image
#
# The question under test: a TLS server that refuses every key exchange
# (port 18445) - does the scanner report it as a failure, or hide it as a
# NO_TLS skip, the same verdict it gives a genuinely plaintext port (18447)?
set -euo pipefail
cd "$(dirname "$0")"

IMAGE=tls-scanner:poc
SRC=tls-scanner-src
OUT=$PWD/upstream-results

if [[ ! -d $SRC ]]; then
  git clone --depth 1 https://github.com/openshift/tls-scanner "$SRC"
fi
if [[ "${1:-}" == rebuild ]] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -f "$SRC/Dockerfile.local" -t "$IMAGE" "$SRC"
fi

echo "== scanner under test =="
(cd "$SRC" && printf '  openshift/tls-scanner %s\n' "$(git log --oneline -1)")
docker run --rm "$IMAGE" -version 2>&1 | sed 's/^/  /'

go build -o ./tlspoc .
SRV_LOG=$(mktemp -t tlspoc-server.XXXXXX)
trap 'kill "${SRV_PID:-}" 2>/dev/null || true; rm -f "$SRV_LOG"' EXIT
GODEBUG=tlsmlkem=0 ./tlspoc >"$SRV_LOG" 2>&1 &
SRV_PID=$!
for _ in $(seq 100); do grep -q READY "$SRV_LOG" && break; sleep 0.05; done

# tlspoc prints one "<port> <name>" line per endpoint, then READY. Those lines
# are the single source of truth for what to scan and how to label it, so the
# port list only has to be edited in main.go.
BANNER=$(grep -n '^READY$' "$SRV_LOG" | head -1 | cut -d: -f1)
if [[ -z $BANNER ]]; then
  echo "tlspoc never printed READY:" >&2
  cat "$SRV_LOG" >&2
  exit 1
fi
ENDPOINTS=$(head -n "$((BANNER - 1))" "$SRV_LOG")
TARGETS=$(awk '{printf "%s127.0.0.1:%s", (NR > 1 ? "," : ""), $1}' <<<"$ENDPOINTS")

echo
echo "== targets =="
echo "$ENDPOINTS"

rm -rf "$OUT"; mkdir -p "$OUT"

echo
echo "== running the real scanner =="
# --network=host so the container reaches the servers on the host loopback.
# Same check the CI job runs: PQC plus an exact X25519MLKEM768 group assertion.
docker run --rm --network=host -v "$OUT:/out:z" "$IMAGE" \
  -targets "$TARGETS" \
  -pqc-check \
  -expected-groups X25519MLKEM768 \
  -expected-groups-mode exact \
  -artifact-dir /out \
  -csv-file results.csv -json-file results.json \
  -junit-file junit_tls_scan.xml -log-file scan.log \
  >"$OUT/stdout.log" 2>&1 || echo "  (scanner exited non-zero, expected with -pqc-check)"

echo
echo "== scanner verdict per port =="
python3 -I - "$OUT" "$ENDPOINTS" <<'PY'
import csv, os, sys, xml.etree.ElementTree as ET
out = sys.argv[1]
# "<port> <name>" per line, straight from tlspoc's banner.
label = {int(p): n for p, n in
         (l.split(None, 1) for l in sys.argv[2].splitlines() if l.strip())}
with open(os.path.join(out, "results.csv")) as f:
    rows = sorted(csv.DictReader(f), key=lambda r: int(r["Port"]))
print("  %-6s %-15s %-14s %-45s %s" % ("PORT", "WHAT IT IS", "STATUS", "REASON", "TLS VERSION"))
for r in rows:
    print("  %-6s %-15s %-14s %-45s %s" % (
        r["Port"], label.get(int(r["Port"]), "?"), r["Status"],
        r["Reason"][:45], r.get("TLS Version") or "-"))

print("\n== junit ==")
t = ET.parse(os.path.join(out, "junit_tls_scan.xml"))
for tc in t.iter("testcase"):
    name = tc.get("name") or ""
    port = next((int(p[5:]) for p in name.split() if p.startswith("port/")), None)
    kind = "groups" if "offer TLS groups" in name else ("pqc" if "PQC" in name else "other")
    f, s = tc.find("failure"), tc.find("skipped")
    if f is not None:
        v = "FAIL  " + " ".join(((f.get("message") or "") + " " + (f.text or "")).split())[:95]
    elif s is not None:
        v = "SKIP  " + " ".join((s.get("message") or "").split())[:95]
    else:
        v = "ok    " + " ".join((tc.findtext("system-out") or "").split())[:95]
    print("  %-6s %-15s %-7s %s" % (port, label.get(port, "?"), kind, v))
suite = t.getroot() if t.getroot().tag == "testsuite" else t.getroot()[0]
print("\n  tests=%s failures=%s skipped=%s" % (
    suite.get("tests"), suite.get("failures"), suite.get("skipped")))
PY

echo
echo "== what the servers logged while being scanned =="
tail -n "+$((BANNER + 1))" "$SRV_LOG" |
  sed -E 's/from 127\.0\.0\.1:[0-9]+/from 127.0.0.1/' |
  sort | uniq -c | sort -rn | head -12 | sed 's/^/  /'

echo
echo "full output in $OUT"
