#!/usr/bin/env bash
#
# Scenario cdn: client -> cdn-sim (sets CF-Connecting-IP, appends to
# X-Forwarded-For, like Cloudflare) -> joomla1, with BFStop reading
# CF-Connecting-IP from the trusted cdn-sim.
#
#   scenarios/cdn.sh setup | test      (needs ./proxy.sh up cdn)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

URL=http://bfstop.test
FORGED=1.2.3.4

setup() {
	reset_bfstop_state
	joomla_config behind_loadbalancer=true force_ssl=0
	apply_settings --trusted="$IP_CDN" --header=CF-Connecting-IP --block-mode=full
}

detect_field() { on_client a -sS "$URL/rig-detect.php" | sed -n "s/^$1: //p"; }

run_tests() {
	setup
	local i
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "$URL/whoami.php" 2> /dev/null && break
		sleep 1
	done

	local remote cf xff
	remote="$(whoami_field a "$URL" REMOTE_ADDR)"
	cf="$(whoami_field a "$URL" HTTP_CF_CONNECTING_IP)"
	xff="$(whoami_field a "$URL" HTTP_X_FORWARDED_FOR)"
	if [ "$remote" = "$IP_CDN" ] && [ "$cf" = "$IP_CLIENT_A" ] && [ "$xff" = "$IP_CLIENT_A" ]; then
		pass "joomla1 sees REMOTE_ADDR=$remote (cdn-sim), CF-Connecting-IP=$cf, X-Forwarded-For=$xff"
	else
		fail "joomla1 should see REMOTE_ADDR=$IP_CDN and CF-Connecting-IP / X-Forwarded-For $IP_CLIENT_A"
		on_client a -sS "$URL/whoami.php" | evidence
	fi
	info "setup assistant: scenario $(detect_field scenario), proposal '$(detect_field proposal)', dry run of the stored settings: $(detect_field preview.address)"
	if [ "$(detect_field scenario)" = "B" ]; then
		info "(scenario B, not D: cdn-sim reaches the site from a private address; behind the real Cloudflare the assistant sees D and proposes its ranges)"
	fi

	# failed logins with forged headers: cdn-sim overwrites CF-Connecting-IP
	local spoof=(-H "CF-Connecting-IP: $FORGED" -H "X-Forwarded-For: $FORGED")
	cf="$(whoami_field a "$URL" HTTP_CF_CONNECTING_IP "${spoof[@]}")"
	xff="$(whoami_field a "$URL" HTTP_X_FORWARDED_FOR "${spoof[@]}")"
	info "with forged headers the node sees CF-Connecting-IP=$cf, X-Forwarded-For=\"$xff\""
	failed_logins a "$URL" 3 "${spoof[@]}" > /dev/null || true
	local failed blocks code
	failed="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
	check "failed logins with a forged CF-Connecting-IP through cdn-sim are recorded under client-a ($failed)" \
		[ "$failed" = "$IP_CLIENT_A" ] || show_evidence a "$URL"
	check "3 failed logins block client-a ($blocks)" [ "$blocks" = "$IP_CLIENT_A" ] || true
	code="$(on_client a -sS -o /dev/null -w '%{http_code}' "$URL/")"
	check "client-a gets 403 ($code)" [ "$code" = "403" ] || true
	code="$(on_client b -sS -o /dev/null -w '%{http_code}' "$URL/")"
	check "client-b still gets through ($code)" [ "$code" = "200" ] || true

	# bypassing the CDN with a forged CF-Connecting-IP
	reset_bfstop_state
	failed_logins b http://joomla1 1 -H "CF-Connecting-IP: $FORGED" > /dev/null || true
	failed="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	check "a forged CF-Connecting-IP sent directly to joomla1 is ignored: recorded $failed (client-b)" \
		[ "$failed" = "$IP_CLIENT_B" ] || show_evidence b http://joomla1 -H "CF-Connecting-IP: $FORGED"

	setup > /dev/null
	summary cdn
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
