#!/usr/bin/env bash
#
# Scenario caddy-tls: client -> Caddy (TLS, local CA) -> joomla1, with
# Joomla's "Behind Load Balancer" and force_ssl (entire site) on.
#
#   scenarios/caddy-tls.sh setup   apply the scenario's settings
#   scenarios/caddy-tls.sh test    apply them and check (needs ./proxy.sh up caddy-tls)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

URL=https://bfstop.test
TLS=(--cacert /ca/root.crt)

setup() {
	reset_bfstop_state
	joomla_config behind_loadbalancer=true force_ssl=2
	apply_settings --trusted="$IP_CADDY" --header=X-Forwarded-For --block-mode=full
}

run_tests() {
	setup
	local i
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "${TLS[@]}" "$URL/whoami.php" 2> /dev/null && break
		sleep 1
	done

	# TLS through Caddy's local CA
	if on_client a -fsS -o /dev/null "${TLS[@]}" "$URL/whoami.php"; then
		pass "TLS to bfstop.test verifies against Caddy's root certificate (--cacert /ca/root.crt)"
	else
		fail "TLS to bfstop.test does not verify against /ca/root.crt"
		on_client a -v "${TLS[@]}" "$URL/whoami.php" 2>&1 | tail -n 20 | evidence
	fi

	# what the node sees
	local remote xff proto
	remote="$(whoami_field a "$URL" REMOTE_ADDR "${TLS[@]}")"
	xff="$(whoami_field a "$URL" HTTP_X_FORWARDED_FOR "${TLS[@]}")"
	proto="$(whoami_field a "$URL" HTTP_X_FORWARDED_PROTO "${TLS[@]}")"
	if [ "$remote" = "$IP_CADDY" ] && [ "$xff" = "$IP_CLIENT_A" ] && [ "$proto" = "https" ]; then
		pass "joomla1 sees REMOTE_ADDR=$remote (Caddy), X-Forwarded-For=$xff (client-a), X-Forwarded-Proto=$proto"
	else
		fail "joomla1 should see REMOTE_ADDR=$IP_CADDY, X-Forwarded-For=$IP_CLIENT_A, X-Forwarded-Proto=https"
		on_client a -sS "${TLS[@]}" "$URL/whoami.php" | evidence
	fi

	# force_ssl behind the proxy: no redirect loop
	local result code redirects
	result="$(on_client a -sS -o /dev/null -L --max-redirs 5 -w '%{http_code} %{num_redirects} %{url_effective}' "${TLS[@]}" "$URL/" 2>&1 || true)"
	read -r code redirects _ <<< "$result"
	if [ "$code" = "200" ] && [ "$redirects" = "0" ]; then
		pass "https://bfstop.test/ answers 200 without a redirect (force_ssl=2 sees the request as HTTPS)"
	else
		fail "https://bfstop.test/ with force_ssl=2: $result (expected 200 and no redirect)"
		on_client a -sS -o /dev/null -D - "${TLS[@]}" "$URL/" | evidence
	fi
	result="$(on_client a -sS -o /dev/null -L --max-redirs 5 -w '%{http_code} %{num_redirects} %{url_effective}' "${TLS[@]}" "http://bfstop.test/" 2>&1 || true)"
	read -r code redirects _ <<< "$result"
	if [ "$code" = "200" ]; then
		pass "http://bfstop.test/ ends at https after $redirects redirect(s) (Caddy redirects to https)"
	else
		fail "http://bfstop.test/: $result"
	fi

	# failed logins through Caddy: recorded under the client's address
	local out
	out="$(failed_logins a "$URL" 3 "${TLS[@]}" || true)"
	echo "$out" | evidence
	local location
	location="$(echo "$out" | awk '$1 == "attempt1" { print $4 }')"
	case "$location" in
		https://*) pass "the redirect after a failed login is absolute https ($location): Joomla sees the site as HTTPS" ;;
		*) fail "the redirect after a failed login is '$location', not https://..." ;;
	esac

	local failed blocks
	failed="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	blocks="$(recorded_blocks | tr '\n' ' ' | sed 's/ $//')"
	if [ "$failed" = "$IP_CLIENT_A" ]; then
		pass "BFStop records the failed logins under client-a's address $IP_CLIENT_A (not Caddy's $IP_CADDY)"
	else
		fail "BFStop recorded the failed logins under '$failed' (expected $IP_CLIENT_A)"
		show_evidence a "$URL" "${TLS[@]}"
	fi
	if [ "$blocks" = "$IP_CLIENT_A" ]; then
		pass "3 failed logins block client-a ($blocks)"
	else
		fail "blocks after 3 failed logins: '$blocks' (expected $IP_CLIENT_A)"
		show_evidence a "$URL" "${TLS[@]}"
	fi

	code="$(on_client a -sS -o /dev/null -w '%{http_code}' "${TLS[@]}" "$URL/")"
	check "client-a gets 403 from the site after the block (got $code)" [ "$code" = "403" ] || true
	code="$(on_client b -sS -o /dev/null -w '%{http_code}' "${TLS[@]}" "$URL/")"
	check "client-b still gets through (got $code)" [ "$code" = "200" ] || true

	info "bfstop:status:"
	jcli bfstop:status 2>&1 | grep -v '^ *$' | evidence || true

	summary caddy-tls
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
