#!/usr/bin/env bash
#
# Scenario tcp-lb: a layer-4 balancer, which adds no header. Plain TCP
# (port 80): BFStop sees the balancer's address for everybody. With the
# PROXY protocol (port 81, Apache's mod_remoteip): REMOTE_ADDR is the client.
# Settings: what the setup assistant proposes for the request.
#
#   scenarios/tcp-lb.sh setup | test      (needs ./proxy.sh up tcp-lb)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

PLAIN=http://bfstop.test
PP=http://bfstop.test:81

setup() {
	reset_bfstop_state
	joomla_config behind_loadbalancer=false force_ssl=0
	apply_settings --no-proxy --block-mode=full
}

detect_field() { on_client a -sS "$1/rig-detect.php" | sed -n "s/^$2: //p"; }

run_tests() {
	setup
	local i
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "$PLAIN/whoami.php" 2> /dev/null && break
		sleep 1
	done

	echo
	info "--- plain TCP (port 80): no header"
	local remote headers
	remote="$(whoami_field a "$PLAIN" REMOTE_ADDR)"
	headers="$(on_client a -sS "$PLAIN/whoami.php" | grep -c '^HTTP_X\|^HTTP_FORWARDED\|^HTTP_CF' || true)"
	check "joomla1 sees REMOTE_ADDR=$remote (the balancer) and no forwarding header ($headers)" \
		all_of "$(is "$remote" "$IP_HAPROXY_TCP")" "$(is "$headers" 0)" || true
	info "setup assistant: scenario $(detect_field "$PLAIN" scenario), proposal '$(detect_field "$PLAIN" proposal)', needsProxySettings $(detect_field "$PLAIN" needsProxySettings)"
	failed_logins a "$PLAIN" 3 > /dev/null || true
	local blocks code
	blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
	code="$(on_client b -sS -o /dev/null -w '%{http_code}' "$PLAIN/")"
	if [ "$blocks" = "$IP_HAPROXY_TCP" ]; then
		finding "layer-4 balancer without PROXY protocol: BFStop records and blocks the balancer's address $blocks; client-b, which never failed a login, then gets $code. The setup assistant calls this scenario $(detect_field "$PLAIN" scenario) (reached directly) and proposes no proxy settings - from the request alone it can't tell a TCP balancer from a direct visitor; nothing BFStop can configure fixes it (the balancer has to pass the address: PROXY protocol, or HTTP mode with a header)."
		info "(from the code, not observed: the block mail's proxy warning, BlockPolicy::mayBeProxy, needs a forwarding header or two accounts logged in from the address - neither is the case here)"
	else
		fail "blocks after 3 failed logins through the TCP balancer: '$blocks' (expected the balancer's $IP_HAPROXY_TCP)"
		show_evidence a "$PLAIN"
	fi

	echo
	info "--- PROXY protocol (port 81, mod_remoteip)"
	setup > /dev/null
	remote="$(whoami_field a "$PP" REMOTE_ADDR)"
	check "joomla1 sees REMOTE_ADDR=$remote (client-a, from the PROXY header)" [ "$remote" = "$IP_CLIENT_A" ] || true
	info "setup assistant: scenario $(detect_field "$PP" scenario), proposal '$(detect_field "$PP" proposal)'"
	check "the setup assistant sees a direct visitor (scenario A) and proposes no proxy" \
		[ "$(detect_field "$PP" scenario)" = "A" ] || true
	failed_logins a "$PP" 3 > /dev/null || true
	blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
	check "with --no-proxy, BFStop records and blocks client-a ($blocks)" [ "$blocks" = "$IP_CLIENT_A" ] || true
	code="$(on_client a -sS -o /dev/null -w '%{http_code}' "$PP/")"
	check "client-a gets 403 ($code)" [ "$code" = "403" ] || true
	code="$(on_client b -sS -o /dev/null -w '%{http_code}' "$PP/")"
	check "client-b still gets through ($code)" [ "$code" = "200" ] || true

	setup > /dev/null
	summary tcp-lb
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
