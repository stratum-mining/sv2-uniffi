#!/bin/sh
# Test the server and the client examples of a language over the network:
#
#   scripts/interoperability-tests.sh cpp|go|python
#
# Generate its bindings first, and build the C++ examples or install the Python
# package, as the README of the language says. Building the scenarios needs the Cap'n
# Proto compiler and its schemas, capnproto and libcapnp-dev on Debian and Ubuntu.
# nc tells whether the server listens.
#
# The server has to pass the scenarios of interoperability-tests-sv2 named below, and
# no others. The rest are "not exercised", which is not a pass: they need an open
# channel, and the Go server refuses to open one. Then the client has to set up a
# connection, and the client of another protocol has to say why it is refused.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
# A release, so that a new scenario cannot fail a PR that changed nothing.
VERSION=v0.1.0
SCENARIOS="C-SC-7 C-SC-8 C-SCS-1 C-SCS-2 M-OEMCS-3 M-OEMCS-6"
# These need an open channel.
WITH_CHANNEL="M-OSMCS-1 M-OEMCS-1 M-NMJ-1 M-NMJ-2 M-NEMJ-1 M-NEMJ-2"
DIR=$HERE/target/interoperability-tests-sv2/$VERSION
# The authority key of the server examples. They all listen on port 34254.
KEY=9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72

# REFUSED is the client of another protocol. Go has none.
case "${1:-}" in
cpp)
	SCENARIOS="$SCENARIOS $WITH_CHANNEL"
	SERVER=build/sv2cpp_example_server_example
	CLIENT=build/sv2cpp_example_client_example
	REFUSED=build/sv2cpp_example_template_distribution_example
	;;
go)
	# Stopping "go run" would leave the server running.
	(cd "$HERE/go" && go build -o ../target/example-server ./examples/server)
	SERVER=../target/example-server
	CLIENT="go run ./examples/client"
	REFUSED=
	;;
python)
	SCENARIOS="$SCENARIOS $WITH_CHANNEL"
	SERVER="python3 examples/server_example.py"
	CLIENT="python3 examples/client_example.py"
	REFUSED="python3 examples/template_distribution_example.py"
	;;
*)
	echo "usage: $0 cpp|go|python" >&2
	exit 2
	;;
esac
cd "$HERE/$1"

if [ ! -d "$DIR" ]; then
	git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$VERSION" \
		https://github.com/stratum-mining/interoperability-tests-sv2 "$DIR"
fi
cat >"$DIR/targets.toml" <<EOF
[[site]]
name = "example server"
authority_public_key = "$KEY"
mining_server_address = "127.0.0.1:34254"
EOF

# The scenarios build with the toolchain their own rust-toolchain.toml names.
unset RUSTUP_TOOLCHAIN
(cd "$DIR" && cargo build --locked --bin sv2-compliance)

if nc -z 127.0.0.1 34254; then
	echo "port 34254 is in use, and what listens there would be tested instead" >&2
	exit 1
fi
# Python holds back what it prints to a file, and loses it when it is stopped.
export PYTHONUNBUFFERED=1
$SERVER >"$DIR/output.txt" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
seconds=0
until nc -z 127.0.0.1 34254; do
	seconds=$((seconds + 1))
	if [ "$seconds" -gt 60 ] || ! kill -0 "$pid" 2>/dev/null; then
		cat "$DIR/output.txt" >&2
		echo "the server does not listen on port 34254" >&2
		exit 1
	fi
	sleep 1
done

failures=
fail() {
	failures="$failures  $1
"
}

(cd "$DIR" && CLICOLOR_FORCE=0 cargo run --quiet --locked --bin sv2-compliance) \
	>"$DIR/report.txt" || fail "a scenario failed"
# The suite succeeds when none fails, and one the server hangs up on counts as
# "not exercised".
for scenario in $SCENARIOS; do
	grep -q "^  ✓ $scenario " "$DIR/report.txt" || fail "$scenario did not pass"
done
for scenario in $(sed -n 's/^  ✓ \([^ ]*\) .*/\1/p' "$DIR/report.txt"); do
	case " $SCENARIOS " in
	*" $scenario "*) ;;
	*) fail "$scenario passes now: add it to SCENARIOS in this script" ;;
	esac
done
# The release has no scenario for a server that does not answer a request for a
# standard channel (M-OSMC-3), but the reason another one is not exercised tells.
[ "$1" != go ] || grep -q "server refused a standard channel" "$DIR/report.txt" ||
	fail "M-OSMC-3: a request for a standard channel was not refused"

# The clients wait forever for a server that is silent, so it has to be a good one.
# Their exit status is not enough: a client that does not look at the answer ends as
# if all went well. So they also have to print what only the answer can tell them.
if [ -z "$failures" ]; then
	if ! said=$($CLIENT 2>&1) || ! printf '%s\n' "$said" | grep -qi "used.version"; then
		fail "did not set up a connection: $CLIENT"
	fi
	printf '%s\n' "$said" >>"$DIR/output.txt"
	if [ -n "$REFUSED" ]; then
		# It asks for the address, the port and the authority key of the server.
		if said=$(printf '127.0.0.1\n34254\n%s\n' "$KEY" | $REFUSED 2>&1) ||
			! printf '%s\n' "$said" | grep -q "unsupported-protocol"; then
			fail "did not report that it was refused, and why: $REFUSED"
		fi
		printf '%s\n' "$said" >>"$DIR/output.txt"
	fi
fi

# A server that lost the port to another one is gone by now, and the other one was
# tested.
kill -0 "$pid" 2>/dev/null || fail "the server stopped before the end of the tests"

if [ -z "$failures" ]; then
	cat "$DIR/report.txt"
	echo "✓ the clients passed"
	exit 0
fi
cat "$DIR/output.txt" "$DIR/report.txt" >&2
cat >&2 <<EOF

Failed:
$failures
The rule behind each scenario, with a link to the specification:
  https://github.com/stratum-mining/interoperability-tests-sv2/blob/$VERSION/COVERAGE.md
To run this again:
  scripts/interoperability-tests.sh $1
EOF
exit 1
