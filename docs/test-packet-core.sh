#!/bin/sh
set -eu
test "$#" -eq 1 || { echo "usage: sh docs/test-packet-core.sh /path/to/continuity" >&2; exit 2; }
companion=$(cd "$1" && pwd)
test -f "$companion/cmd/continuity-core/main_darwin_test.go"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go test -race -c -o "$tmp/system" ./internal/system
cat > "$tmp/driver" <<'DRIVER'
#!/bin/sh
set -eu
export CELARE_PACKET_FIXTURE="$1"
export CELARE_PACKET_BINARY="$(dirname "$0")/core"
exec "$(dirname "$0")/system" -test.run '^TestManagedPacketDriver$' -test.v >&2
DRIVER
chmod 700 "$tmp/driver"
cd "$companion"
go build -o "$tmp/core" ./cmd/continuity-core
GORACE=atexit_sleep_ms=0 CONTINUITY_CORE_BINARY="$tmp/driver" go test -race -count="${COUNT:-1}" -timeout=180s -v -run '^Test(Extended|Failover|Session|ExtendedSession)?PacketProcess$' ./cmd/continuity-core
