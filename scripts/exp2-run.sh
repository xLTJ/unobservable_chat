#!/usr/bin/env bash

set -u

if [ $# -lt 3 ]; then
	echo "usage: $0 <bin-dir> <seed> <out-dir> [generator flags...]" >&2
	exit 2
fi
binDir=$1
seed=$2
outDir=$3
shift 3

port=9735
room=exp2
export UC_PASSWORD=${UC_PASSWORD:-exp2-local}

# Tor mode: set EXP2_ONION to the relay's onion address. The talker then connects through the client tor
# instance (SOCKS on 127.0.0.1:9052), and the client tor's connections to its guards are captured too.
# Tor may use more than one guard, so after the join the script asks the client tor's control port
# (127.0.0.1:9053, cookie authentication) which of them carries the talker's circuit.
# The listener stays on loopback, so that connection carries the talker alone.
onion=${EXP2_ONION:-}
socks=127.0.0.1:9052
controlPort=9053

for program in relay client generator; do
	if [ ! -x "$binDir/$program" ]; then
		echo "missing $binDir/$program; build first" >&2
		exit 2
	fi
done
if [ -n "$(ss -Hltn "sport = :$port")" ]; then
	echo "port $port is in use; stop the running relay first" >&2
	exit 2
fi
if [ -e "$outDir" ]; then
	echo "$outDir exists; give a new output directory" >&2
	exit 2
fi
if [ -n "$onion" ]; then
	torPids=$(pgrep -f 'tor .*client\.torrc')
	if [ "$(echo "$torPids" | grep -c .)" -ne 1 ]; then
		echo "Tor mode: expected exactly one 'tor -f client.torrc' process, found: ${torPids:-none}" >&2
		exit 2
	fi
	if [ -z "$(ss -Hltn "sport = :${socks##*:}")" ]; then
		echo "Tor mode: nothing listens on $socks; start the client tor first" >&2
		exit 2
	fi
	if [ -z "$(ss -Hltn "sport = :$controlPort")" ]; then
		echo "Tor mode: nothing listens on control port $controlPort; add it to client.torrc and restart tor" >&2
		exit 2
	fi
fi

# the client tor's established connections that leave the machine: "local peer", one per line
torConnections() {
	ss -tnpH state established | grep "pid=$torPids," | awk '{print $3, $4}' | grep -Ev ' (127\.|\[::1\]|\[::ffff:127\.)'
}

# send control commands to the client tor, print its replies without the CRs
torControl() {
	local cookieFile cookie
	exec 4<> "/dev/tcp/127.0.0.1/$controlPort" || return 1
	printf 'PROTOCOLINFO 1\r\n' >&4
	cookieFile=$(head -2 <&4 | tr -d '\r' | sed -n 's/.*COOKIEFILE="\([^"]*\)".*/\1/p')
	cookie=$(xxd -p -c 64 "$cookieFile")
	printf 'AUTHENTICATE %s\r\n' "$cookie" >&4
	for command in "$@"; do printf '%s\r\n' "$command" >&4; done
	printf 'QUIT\r\n' >&4
	tr -d '\r' <&4
	exec 4>&-
}

# the first hop of the circuit that carries the talker's stream to the onion, as "ip:orport"
talkerGuard() {
	local circuit fingerprint
	circuit=$(torControl 'GETINFO stream-status' | sed 's/^250[-+ ]stream-status=//' \
		| awk -v target="$onion" '$2 == "SUCCEEDED" && index($4, target) == 1 {print $3}')
	[ "$(echo "$circuit" | grep -c .)" -eq 1 ] || return 1
	fingerprint=$(torControl 'GETINFO circuit-status' | sed 's/^250[-+ ]circuit-status=//' \
		| awk -v id="$circuit" '$1 == id {print $3}' | cut -d, -f1 | sed 's/^\$//; s/[~=].*//')
	[ -n "$fingerprint" ] || return 1
	echo "circuit $circuit, first hop $fingerprint" >> "$outDir/run.info"
	torControl "GETINFO ns/id/$fingerprint" | awk '$1 == "r" {print $7 ":" $8; exit}'
}
mkdir -p "$outDir"
outDir=$(cd "$outDir" && pwd)
binDir=$(cd "$binDir" && pwd)

fifoDir=$(mktemp -d)
pids=""

# stop whatever is still running when the script exits, for any reason
cleanup() {
	for pid in $pids; do
		kill "$pid" 2>/dev/null
	done
	rm -rf "$fifoDir"
}
trap cleanup EXIT

fail() {
	echo "run failed: $*" | tee -a "$outDir/run.info" >&2
	exit 1
}

# wait up to $1 seconds for the command in the remaining arguments to succeed
waitFor() {
	local seconds=$1
	shift
	for _ in $(seq $((seconds * 10))); do
		"$@" && return 0
		sleep 0.1
	done
	return 1
}

{
	echo "started: $(date -Is)"
	echo "bin-dir: $binDir"
	echo "seed: $seed"
	echo "generator flags: $*"
	echo "client build info:"
	go version -m "$binDir/client" 2>/dev/null | grep -E 'build\s+(-tags|-race|vcs\.revision|vcs\.modified)' || echo "  (go not on PATH)"
} > "$outDir/run.info"

# 1. capture
dumpcap -q -i lo -f "tcp port $port" -w "$outDir/capture.pcapng" 2> "$outDir/dumpcap.err" &
capturePid=$!
pids="$pids $capturePid"
waitFor 5 test -s "$outDir/capture.pcapng" || fail "dumpcap did not start (see dumpcap.err)"

# 1b. Tor mode: every connection the client tor has to a relay, captured on every interface; which one
# carries the talker is known only after the join (4.)
if [ -n "$onion" ]; then
	torCaptured=$(torConnections)
	[ -n "$torCaptured" ] || fail "the client tor has no outside connection; wait for 'Bootstrapped 100%'"
	torFilter=""
	while read -r torLocal torPeer; do
		torPeerHost=${torPeer%:*}
		torPeerHost=${torPeerHost#[}
		torPeerHost=${torPeerHost%]}
		torFilter="$torFilter${torFilter:+ or }(host $torPeerHost and tcp port ${torLocal##*:})"
	done <<< "$torCaptured"
	{
		echo "tor mode: talker through $socks to $onion"
		echo "tor version: $(tor --version 2>/dev/null | head -1)"
		echo "tor-captured: $(echo "$torCaptured" | paste -sd, -)"
	} >> "$outDir/run.info"
	dumpcap -q -i any -f "$torFilter" -w "$outDir/tor-capture.pcapng" 2> "$outDir/tor-dumpcap.err" &
	torCapturePid=$!
	pids="$pids $torCapturePid"
	waitFor 5 test -s "$outDir/tor-capture.pcapng" || fail "dumpcap on the tor connection did not start (see tor-dumpcap.err)"
fi
sleep 1

# 2. relay
"$binDir/relay" 2> "$outDir/relay.err" &
relayPid=$!
pids="$pids $relayPid"
relayListening() { [ -n "$(ss -Hltn "sport = :$port")" ]; }
waitFor 5 relayListening || fail "relay did not start (see relay.err)"

# 3. listener: founds the room and never types
"$binDir/client" -name listener -room "$room" -timing "$outDir/listener.timing" \
	< /dev/null > "$outDir/listener.out" 2> "$outDir/listener.err" &
listenerPid=$!
pids="$pids $listenerPid"
waitFor 10 grep -q "room successfully created" "$outDir/listener.err" || fail "listener did not found the room (see listener.err)"

# 4. talker, fed by the generator through a named pipe
mkfifo "$fifoDir/talker.in"
talkerFailed() {
	grep -q "no reply from the room" "$outDir/talker.err" && fail "talker got no reply from the room; restart the run"
	fail "talker exited early (see talker.err)"
}
if [ -z "$onion" ]; then
	"$binDir/client" -name talker -room "$room" -timing "$outDir/talker.timing" \
		< "$fifoDir/talker.in" > "$outDir/talker.out" 2> "$outDir/talker.err" &
	talkerPid=$!
	pids="$pids $talkerPid"
else
	# Tor mode: joining through an onion service takes seconds, so the generator, and with it the settle
	# time, starts only once the talker has joined. The script holds the pipe open meanwhile, so the
	# talker can open it before the generator does.
	exec 3<> "$fifoDir/talker.in"
	"$binDir/client" -name talker -room "$room" -socks "$socks" -relay "$onion" -timing "$outDir/talker.timing" \
		< "$fifoDir/talker.in" > "$outDir/talker.out" 2> "$outDir/talker.err" 3>&- &
	talkerPid=$!
	pids="$pids $talkerPid"
	talkerJoined() { grep -q "room successfully joined" "$outDir/talker.err" || ! kill -0 "$talkerPid" 2>/dev/null; }
	waitFor 90 talkerJoined || fail "talker did not join within 90 s (see talker.err)"
	kill -0 "$talkerPid" 2>/dev/null || talkerFailed
	echo "talker joined: $(date -Is)" >> "$outDir/run.info"

	# which captured connection carries the talker's circuit
	torGuard=$(talkerGuard) || fail "could not find the talker's circuit through the control port"
	[ -n "$torGuard" ] || fail "could not find the address of the talker's first hop"
	torConnection=$(echo "$torCaptured" | awk -v peer="$torGuard" '$2 == peer')
	[ -n "$torConnection" ] || fail "the talker's first hop $torGuard is not one of the captured connections"
	torLocal=${torConnection%% *}
	{
		echo "tor-local-port: ${torLocal##*:}"
		echo "tor-remote: $torGuard"
	} >> "$outDir/run.info"
fi
"$binDir/generator" -seed "$seed" -log "$outDir/phases.log" "$@" \
	> "$fifoDir/talker.in" 2> "$outDir/generator.err" 3>&- &
generatorPid=$!
pids="$pids $generatorPid"
[ -n "$onion" ] && exec 3>&-

# 5. wait for the generator; a talker that dies first fails the run. In Tor mode, the connection that
# carries the talker's circuit must stay up (a stream can't move to another circuit, so it then stays put).
while kill -0 "$generatorPid" 2>/dev/null; do
	kill -0 "$talkerPid" 2>/dev/null || talkerFailed
	if [ -n "$onion" ] && ! torConnections | grep -qxF "$torConnection"; then
		fail "the client tor's connection to the talker's first hop closed during the run"
	fi
	sleep 1
done
wait "$generatorPid"
generatorStatus=$?
[ "$generatorStatus" -eq 0 ] || fail "generator exited with $generatorStatus (see generator.err)"

# a few ticks for the last line's cells to arrive and be logged; over Tor, a few more
if [ -n "$onion" ]; then sleep 5; else sleep 3; fi

kill "$talkerPid" "$listenerPid" 2>/dev/null
sleep 0.5
kill "$relayPid" 2>/dev/null
sleep 1
kill "$capturePid" ${torCapturePid:-} 2>/dev/null
wait 2>/dev/null
pids=""

# one for one: generator lines = talker's up msg = listener's down msg = listener's printed lines
lines=$(grep -c ' line$' "$outDir/phases.log")
talkerUp=$(grep -c ' up msg$' "$outDir/talker.timing")
listenerDown=$(grep -c ' down msg$' "$outDir/listener.timing")
printed=$(wc -l < "$outDir/listener.out")
{
	echo "stopped: $(date -Is)"
	echo "generator lines: $lines, talker up msg: $talkerUp, listener down msg: $listenerDown, listener printed: $printed"
} | tee -a "$outDir/run.info"

if [ "$lines" -ne "$talkerUp" ] || [ "$lines" -ne "$listenerDown" ] || [ "$lines" -ne "$printed" ]; then
	fail "counts differ"
fi
echo "run ok: $outDir"
