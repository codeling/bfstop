#!/usr/bin/env bash
#
# Scenario lb: client -> HAProxy (HTTP mode, round robin) -> joomla1 + joomla2,
# one database, one Joomla root (shared). Failed logins alternate between the
# nodes and must add up to one block, which both nodes enforce.
#
#   scenarios/lb.sh setup | test      (needs ./proxy.sh up lb)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

URL=http://bfstop.test

setup() {
	reset_bfstop_state
	# HAProxy speaks plain HTTP here: no force_ssl
	joomla_config behind_loadbalancer=true force_ssl=0
	apply_settings --trusted="$IP_HAPROXY" --header=X-Forwarded-For --block-mode=full
}

# the nodes that answered N requests of client $1 to $2: "<node> <status>" per line
answers() {
	local which="$1" url="$2" n="$3" i
	for i in $(seq "$n"); do
		on_client "$which" -sS -o /dev/null -w '%header{x-node} %{http_code}\n' "$url"
	done
}

run_tests() {
	setup
	local i
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "$URL/whoami.php" 2> /dev/null && break
		sleep 1
	done

	# both nodes behind HAProxy, each seeing HAProxy as the peer
	local seen
	seen="$(for i in 1 2 3 4; do on_client a -sS "$URL/whoami.php" | sed -n 's/^node: //p'; done | sort -u | tr '\n' ' ')"
	check "HAProxy balances between both nodes (whoami.php answered by: $seen)" [ "$seen" = "joomla1 joomla2 " ] || true
	local remote xff
	remote="$(whoami_field a "$URL" REMOTE_ADDR)"
	xff="$(whoami_field a "$URL" HTTP_X_FORWARDED_FOR)"
	if [ "$remote" = "$IP_HAPROXY" ] && [ "$xff" = "$IP_CLIENT_A" ]; then
		pass "the nodes see REMOTE_ADDR=$remote (HAProxy), X-Forwarded-For=$xff (client-a)"
	else
		fail "the nodes should see REMOTE_ADDR=$IP_HAPROXY and X-Forwarded-For=$IP_CLIENT_A"
		on_client a -sS "$URL/whoami.php" | evidence
	fi

	# failed logins: one form, then posts that alternate between the nodes
	local out
	out="$(failed_logins a "$URL" 3 || true)"
	echo "$out" | evidence
	local nodes
	nodes="$(echo "$out" | awk '$1 ~ /^attempt/ { print $3 }' | sort -u | tr '\n' ' ')"
	check "the failed logins were handled by both nodes ($nodes)" [ "$nodes" = "joomla1 joomla2 " ] || true

	local failed blocks count
	failed="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	count="$(sql "SELECT COUNT(*) FROM jos_bfstop_failedlogin")"
	blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
	if [ "$failed" = "$IP_CLIENT_A" ] && [ "$count" = "3" ]; then
		pass "all 3 failed logins are recorded under client-a's address $IP_CLIENT_A, whichever node had them"
	else
		fail "failed logins recorded: $count under '$failed' (expected 3 under $IP_CLIENT_A)"
		show_evidence a "$URL"
	fi
	if [ "$blocks" = "$IP_CLIENT_A" ]; then
		pass "the failed logins of both nodes add up to a block of client-a ($blocks)"
	else
		fail "blocks: '$blocks' (expected $IP_CLIENT_A)"
		show_evidence a "$URL"
	fi

	local got
	got="$(answers a "$URL/" 4 | sort -u | tr '\n' ',' | sed 's/,$//')"
	check "client-a gets 403 from both nodes ($got)" [ "$got" = "joomla1 403,joomla2 403" ] || true
	got="$(answers b "$URL/" 4 | sort -u | tr '\n' ',' | sed 's/,$//')"
	check "client-b still gets through on both nodes ($got)" [ "$got" = "joomla1 200,joomla2 200" ] || true
	blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
	check "HAProxy's own address was never blocked (blocks: $blocks)" [ "$blocks" = "$IP_CLIENT_A" ] || true

	summary lb
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
