#!/usr/bin/env bash
#
# Scenario blockmodes: blocking through .htaccess behind proxies (scenarios
# caddy-tls and lb again), with shared and with separate Joomla files per
# node. What the web server enforces is told apart from what Joomla (PHP)
# enforces by requesting a static file (README.txt), which only the web
# server can refuse, and the site (index.php), which BFStop refuses itself.
#
#   scenarios/blockmodes.sh setup | test      (needs ./proxy.sh up blockmodes)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

CADDY=https://bfstop.test
LB=http://haproxy
TLS=(--cacert /ca/root.crt)
STATIC=/README.txt

setup() {
	reset_bfstop_state
	joomla_config behind_loadbalancer=true force_ssl=0
	apply_settings --trusted="$IP_CADDY,$IP_HAPROXY" --header=X-Forwarded-For --block-mode=htaccess
}

status_of() { on_client "$1" -sS -o /dev/null -w '%{http_code}' "${@:2}"; }
# whether the block section of the .htaccess of a Joomla root (joomla |
# joomla2) has an address: <If "(-R '<address>') ..."> Require all denied
htaccess_has() {
	sed -n '/# BEGIN BFStop Blocks/,/# END BFStop Blocks/p' "$DATA_DIR/$1/.htaccess" 2> /dev/null | grep -qF -- "-R '$2'"
}
htaccess_section() {
	sed -n '/# BEGIN BFStop Blocks/,/# END BFStop Blocks/p' "$DATA_DIR/$1/.htaccess" 2> /dev/null | evidence
}

# joomla2 with shared (joomla) or separate (joomla2) files
joomla2_root() {
	local root="$1"
	podman rm -f "$(c joomla2)" > /dev/null
	JOOMLA2_ROOT="$root" compose blockmodes up -d joomla2 > /dev/null 2>&1
	local i
	for i in $(seq 30); do
		# client-b: client-a may be blocked by a .htaccess entry left over
		on_client b -fsS -o /dev/null http://joomla2/whoami.php 2> /dev/null && return 0
		sleep 1
	done
	fail "joomla2 did not come up with DATA_DIR/$root"
	podman logs --tail 10 "$(c joomla2)" 2>&1 | evidence
}

run_tests() {
	local out i code
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "${TLS[@]}" "$CADDY/whoami.php" 2> /dev/null && break
		sleep 1
	done
	joomla2_root joomla

	echo
	info "--- A: Caddy -> joomla1, blocking through .htaccess, proxies trusted"
	reset_bfstop_state
	joomla_config behind_loadbalancer=true force_ssl=0
	out="$(jcli bfstop:setup --trusted="$IP_CADDY,$IP_HAPROXY" --header=X-Forwarded-For --block-mode=htaccess -n 2>&1)"
	echo "$out" | grep -v '^ *$' | evidence
	sql "UPDATE jos_extensions SET params = JSON_SET(params, '\$.blockNumber', '3', '\$.riskKnownIpEnabled', '0',
		'\$.riskCommonUsernameEnabled', '0', '\$.riskUserAgentEnabled', '0', '\$.accountAttackEnabled', '0', '\$.logLevel', '64')
		WHERE type = 'component' AND element = 'com_bfstop'"
	show_settings
	if echo "$out" | grep -v 'Blocking mode: htaccess' | grep -qi 'htaccess\|behind a proxy'; then
		info "bfstop:setup said something about .htaccess behind a proxy (above)"
	else
		finding "bfstop:setup --block-mode=htaccess with trusted proxies saves it without a word; the setup assistant's page has a warning for exactly this (COM_BFSTOP_SETUP_BLOCKMODE_WARNING_HTACCESSPROXY: behind a proxy, the web server compares the .htaccess entries with the proxy's address), the command line doesn't show it"
	fi
	failed_logins a "$CADDY" 3 "${TLS[@]}" > /dev/null || true
	if htaccess_has joomla "$IP_CLIENT_A"; then
		pass ".htaccess blocks client-a's address $IP_CLIENT_A"
	else
		fail ".htaccess has no entry for $IP_CLIENT_A"
		htaccess_section joomla
		show_evidence a "$CADDY" "${TLS[@]}"
	fi
	code="$(status_of a "${TLS[@]}" "$CADDY/")"
	check "client-a gets $code for the site through Caddy (BFStop's own check in PHP)" [ "$code" = "403" ] || true
	code="$(status_of a "${TLS[@]}" "$CADDY$STATIC")"
	if [ "$code" = "200" ]; then
		finding "behind Caddy the .htaccess entry for $IP_CLIENT_A turns away nothing: Apache compares it with Caddy's address, so the blocked client still gets static files and every PHP script outside Joomla ($STATIC: $code); only Joomla's pages are refused, by BFStop's PHP check"
	else
		info "client-a gets $code for $STATIC through Caddy"
	fi
	code="$(status_of a "http://joomla1$STATIC")"
	check "the same entry does work for a direct request of client-a to joomla1 ($STATIC: $code)" [ "$code" = "403" ] || true

	echo
	info "--- A2: Caddy -> joomla1, .htaccess, but NO proxy configured (the proxy's address gets in)"
	reset_bfstop_state
	apply_settings --no-proxy --block-mode=htaccess > /dev/null
	show_settings
	failed_logins a "$CADDY" 3 "${TLS[@]}" > /dev/null || true
	if htaccess_has joomla "$IP_CADDY"; then
		code="$(status_of b "${TLS[@]}" "$CADDY$STATIC")"
		local site
		site="$(status_of b "${TLS[@]}" "$CADDY/")"
		finding "without proxy settings, 3 failed logins of client-a write Caddy's address $IP_CADDY into .htaccess: Apache now turns away every request through Caddy - client-b gets $site for the site, $code for $STATIC - including the administrator's, so the block can't be lifted in the backend (bfstop:unblock on the command line does it)"
		out="$(jcli bfstop:unblock "$IP_CADDY" -n 2>&1 || true)"
		echo "$out" | grep -v '^ *$' | evidence
		code="$(status_of b "${TLS[@]}" "$CADDY/")"
		if ! htaccess_has joomla "$IP_CADDY" && [ "$code" = "200" ]; then
			pass "bfstop:unblock $IP_CADDY takes the entry out of .htaccess, client-b gets through again ($code)"
		else
			fail "after bfstop:unblock $IP_CADDY: entry still there or client-b gets $code"
			htaccess_section joomla
		fi
	else
		info "without proxy settings: .htaccess section after 3 failed logins of client-a through Caddy:"
		htaccess_section joomla
	fi

	echo
	info "--- B: HAProxy -> joomla1 + joomla2, .htaccess, SHARED Joomla files"
	setup > /dev/null
	failed_logins a "$LB" 3 > /dev/null || true
	check "the shared .htaccess blocks client-a" htaccess_has joomla "$IP_CLIENT_A" || true
	local n1 n2
	n1="$(status_of a "http://joomla1$STATIC")"
	n2="$(status_of a "http://joomla2$STATIC")"
	check "both nodes' web servers turn away client-a's direct requests (joomla1 $n1, joomla2 $n2)" \
		all_of "$(is "$n1" 403)" "$(is "$n2" 403)" || true
	code="$(status_of a "$LB$STATIC")"
	if [ "$code" = "200" ]; then
		finding "through HAProxy, client-a still gets $STATIC ($code): the shared .htaccess entry is compared with HAProxy's address"
	fi

	echo
	info "--- C: HAProxy -> joomla1 + joomla2, .htaccess, SEPARATE Joomla files"
	reset_bfstop_state
	rm -rf "$DATA_DIR/joomla2"
	cp -a "$DATA_DIR/joomla" "$DATA_DIR/joomla2"
	joomla2_root joomla2
	setup > /dev/null
	out="$(failed_logins a "$LB" 3 || true)"
	echo "$out" | evidence
	local writer
	writer="$(echo "$out" | awk '$1 == "attempt3" { print $3 }')"
	local h1=no h2=no
	htaccess_has joomla "$IP_CLIENT_A" && h1=yes
	htaccess_has joomla2 "$IP_CLIENT_A" && h2=yes
	info "the blocking (3rd) failed login was handled by $writer; .htaccess entry on joomla1: $h1, on joomla2: $h2"
	if [ "$h1" != "$h2" ]; then
		finding "with separate Joomla files per node, the block reaches only the .htaccess of the node that handled the blocking login ($writer); the other node's web server doesn't know it (joomla1 $h1, joomla2 $h2)"
	elif [ "$h1" = "yes" ]; then
		pass "both nodes' .htaccess files have the block"
	else
		fail "neither node's .htaccess has the block"
	fi
	n1="$(status_of a "$LB/")"
	n2="$(status_of a "$LB/")"
	check "Joomla (BFStop's PHP check, one database) refuses client-a on both nodes ($n1, $n2)" \
		all_of "$(is "$n1" 403)" "$(is "$n2" 403)" || true
	n1="$(status_of a "http://joomla1$STATIC")"
	n2="$(status_of a "http://joomla2$STATIC")"
	info "direct static requests of client-a: joomla1 $n1, joomla2 $n2"
	# lifting the block on the node without the entry leaves the other's
	local other=joomla1 writer_root=joomla2
	[ "$writer" = "joomla1" ] && other=joomla2 writer_root=joomla
	if [ "$h1" != "$h2" ]; then
		jexec_on "$other" php cli/joomla.php bfstop:unblock "$IP_CLIENT_A" -n > /dev/null 2>&1 || true
		if htaccess_has "$writer_root" "$IP_CLIENT_A"; then
			code="$(status_of a "http://$writer$STATIC")"
			finding "bfstop:unblock run on $other lifts the block in the database, but $writer's .htaccess keeps its entry for $IP_CLIENT_A ($writer still answers $code to client-a's direct requests) (not observed here, from the code: the daily maintenance of that node takes lifted blocks out of its file)"
		else
			info "after bfstop:unblock on $other, $writer's .htaccess no longer has the entry"
		fi
	fi

	reset_bfstop_state
	joomla2_root joomla
	rm -rf "$DATA_DIR/joomla2"
	setup > /dev/null
	summary blockmodes
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
