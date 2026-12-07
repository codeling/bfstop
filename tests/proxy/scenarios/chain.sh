#!/usr/bin/env bash
#
# Scenario chain: client -> Caddy (TLS) -> HAProxy -> joomla1. The node sees
# REMOTE_ADDR = HAProxy and X-Forwarded-For "client, caddy". Run with three
# trusted-proxy lists - {haproxy}, {haproxy, caddy} and {caddy} - and report
# which address BFStop records in each, and what the setup assistant's code
# (ProxyDetector, through rig-detect.php) and bfstop:status say.
#
#   scenarios/chain.sh setup | test      (needs ./proxy.sh up chain)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

URL=https://bfstop.test
TLS=(--cacert /ca/root.crt)

# the right configuration: both proxies trusted
setup() {
	reset_bfstop_state
	joomla_config behind_loadbalancer=true force_ssl=2
	apply_settings --trusted="$IP_HAPROXY,$IP_CADDY" --header=X-Forwarded-For --block-mode=full
}

detect() { on_client a -sS "${TLS[@]}" "$URL/rig-detect.php"; }
detect_field() { detect | sed -n "s/^$1: //p"; }

# variant TRUSTED EXPECTED_ADDRESS: one failed login, what is recorded
variant() {
	local trusted="$1" expected="$2"
	echo
	info "--- trusted proxies: $trusted"
	reset_bfstop_state
	apply_settings --trusted="$trusted" --header=X-Forwarded-For --block-mode=full
	info "setup assistant (ProxyDetector) for client-a's request:"
	detect | grep -E '^(REMOTE_ADDR|scenario|detected\.(header|last|fromTrusted)|proposal|preview\.|loadBalancerHint)' | evidence
	info "bfstop:status: $(jcli bfstop:status 2>&1 | grep -E 'Trusted proxies|Header ' | sed 's/  */ /g' | tr '\n' ';')"
	failed_logins a "$URL" 1 "${TLS[@]}" > /dev/null || true
	RECORDED="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	PREVIEW="$(detect_field preview.address)"
	if [ "$RECORDED" = "$expected" ]; then
		pass "trusted {$trusted}: BFStop records $RECORDED (expected $expected)"
	else
		fail "trusted {$trusted}: BFStop records '$RECORDED', expected $expected"
		show_evidence a "$URL" "${TLS[@]}"
	fi
	check "trusted {$trusted}: the dry run (preview) shows the address BFStop records ($PREVIEW)" [ "$PREVIEW" = "$RECORDED" ] || true
}

run_tests() {
	setup
	local i
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "${TLS[@]}" "$URL/whoami.php" 2> /dev/null && break
		sleep 1
	done
	local remote xff
	remote="$(whoami_field a "$URL" REMOTE_ADDR "${TLS[@]}")"
	xff="$(whoami_field a "$URL" HTTP_X_FORWARDED_FOR "${TLS[@]}")"
	if [ "$remote" = "$IP_HAPROXY" ] && [ "$xff" = "$IP_CLIENT_A, $IP_CADDY" ]; then
		pass "joomla1 sees REMOTE_ADDR=$remote (HAProxy) and X-Forwarded-For \"$xff\" (client, caddy)"
	else
		fail "joomla1 should see REMOTE_ADDR=$IP_HAPROXY and X-Forwarded-For \"$IP_CLIENT_A, $IP_CADDY\""
		on_client a -sS "${TLS[@]}" "$URL/whoami.php" | evidence
	fi

	# 1. only the proxy next to the server: Caddy's entry is taken as the client
	variant "$IP_HAPROXY" "$IP_CADDY"
	local proposal
	proposal="$(detect_field proposal)"
	if [ "$RECORDED" = "$IP_CADDY" ]; then
		finding "chain with only HAProxy trusted: every visitor is counted under Caddy's address $IP_CADDY (the last entry that isn't a trusted proxy). The setup assistant's proposal for this request is '$proposal' - only the proxy next to the server - so accepting it gives exactly this; its dry run shows $PREVIEW (a private address, not the administrator's)."
		failed_logins a "$URL" 2 "${TLS[@]}" > /dev/null || true
		local blocks code
		blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
		code="$(on_client b -sS -o /dev/null -w '%{http_code}' "${TLS[@]}" "$URL/")"
		if [ "$blocks" = "$IP_CADDY" ] && [ "$code" = "403" ]; then
			finding "... and 3 failed logins of client-a block $blocks: client-b, which never failed a login, gets $code (everybody behind Caddy is locked out; the admin mail would say the address may be a proxy - BlockPolicy::mayBeProxy - but nothing stops the block)"
		else
			info "after 3 failed logins of client-a: blocks '$blocks', client-b gets $code"
		fi
	fi

	# 2. both proxies trusted: the client
	variant "$IP_HAPROXY,$IP_CADDY" "$IP_CLIENT_A"
	check "both trusted: the request counts as coming from a trusted proxy (fromTrusted=$(detect_field detected.fromTrusted))" \
		[ "$(detect_field detected.fromTrusted)" = "yes" ] || true

	# 3. only Caddy: the request comes from HAProxy, which isn't trusted, so the
	#    header is ignored and HAProxy's address is taken
	variant "$IP_CADDY" "$IP_HAPROXY"
	if [ "$RECORDED" = "$IP_HAPROXY" ]; then
		finding "chain with only Caddy trusted: the request comes from HAProxy ($IP_HAPROXY), which isn't trusted, so the header is ignored and every visitor is counted under HAProxy's address (preview.problem=$(detect_field preview.problem))."
	fi
	local warning
	warning="$(bfstop_log 'did not originate from the configured proxy' | tail -n 1)"
	if [ -n "$warning" ]; then
		pass "BFStop logs a warning that the request didn't come from the configured proxy"
		echo "$warning" | cut -c1-300 | evidence
	else
		fail "no warning in BFStop's log about the request from the untrusted HAProxy"
	fi

	setup > /dev/null
	summary chain
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
