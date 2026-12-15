#!/bin/sh
set -eu
test "$#" -eq 1 || { echo "usage: sh docs/test-local-socks.sh /path/to/companion" >&2; exit 2; }
companion=$(cd "$1" && pwd)
test -f "$companion/internal/relay/local_darwin_test.go"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go test -c -o "$tmp/engine" ./internal/engine
cat > "$tmp/driver" <<'DRIVER'
#!/bin/sh
set -eu
export CELARE_TEST_LOCALSOCKS="$1"
exec "$(dirname "$0")/engine" -test.v -test.run '^TestLocalSOCKSCompanion$'
DRIVER
chmod 700 "$tmp/driver"
(cd "$companion" && CONTINUITY_TEST_DRIVER="$tmp/driver" go test -race -count=1 -v -run '^TestLocalBridge$' ./internal/relay) >"$tmp/result" 2>&1 || { cat "$tmp/result"; exit 1; }
grep -F -- '--- PASS: TestLocalSOCKSCompanion' "$tmp/result"
grep -F -- '--- PASS: TestLocalBridge' "$tmp/result"
