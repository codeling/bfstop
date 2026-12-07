#!/usr/bin/env bash
#
# Scenario spoof: a client sends its own X-Forwarded-For (and
# CF-Connecting-IP) - through Caddy, through HAProxy, and directly to joomla1.
# BFStop must always record the client's real address, never the forged one.
#
#   scenarios/spoof.sh setup | test      (needs ./proxy.sh up spoof)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

FORGED=1.2.3.4
TLS=(--cacert /ca/root.crt)

setup() {
	reset_bfstop_state
	# HAProxy and the direct requests are plain HTTP: no force_ssl
	joomla_config behind_loadbalancer=true force_ssl=0
	apply_settings --trusted="$IP_CADDY,$IP_HAPROXY" --header=X-Forwarded-For --block-mode=full
}

# attempt NAME URL EXPECTED [curl options...]: one failed login of client-a
# with the forged headers, what the node saw and what BFStop recorded
attempt() {
	local name="$1" url="$2" expected="$3"
	shift 3
	reset_bfstop_state
	local seen
	seen="$(whoami_field a "$url" HTTP_X_FORWARDED_FOR "$@")"
	failed_logins a "$url" 1 "$@" > /dev/null || true
	local recorded
	recorded="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	if [ "$recorded" = "$expected" ]; then
		pass "$name: BFStop records $recorded (the node saw X-Forwarded-For \"$seen\")"
	else
		fail "$name: BFStop records '$recorded', expected $expected (the node saw X-Forwarded-For \"$seen\")"
		show_evidence a "$url" "$@"
	fi
}

run_tests() {
	setup
	local i
	for i in $(seq 30); do
		on_client a -fsS -o /dev/null "${TLS[@]}" "https://bfstop.test/whoami.php" 2> /dev/null && break
		sleep 1
	done
	local spoof=(-H "X-Forwarded-For: $FORGED" -H "CF-Connecting-IP: $FORGED")

	attempt "forged X-Forwarded-For through Caddy (replaces it)" https://bfstop.test "$IP_CLIENT_A" "${TLS[@]}" "${spoof[@]}"
	attempt "forged X-Forwarded-For through HAProxy (appends to it)" http://haproxy "$IP_CLIENT_A" "${spoof[@]}"
	attempt "forged chain '$FORGED, <caddy>' through HAProxy (claims to have passed the trusted Caddy)" \
		http://haproxy "$IP_CLIENT_A" -H "X-Forwarded-For: $FORGED, $IP_CADDY"
	attempt "forged X-Forwarded-For directly to joomla1, proxy settings on (not from a trusted proxy)" \
		http://joomla1 "$IP_CLIENT_A" "${spoof[@]}"
	if [ -n "$(bfstop_log 'did not originate from the configured proxy')" ]; then
		pass "the direct request is logged as not coming from the configured proxy"
	else
		fail "no warning in BFStop's log about the direct request"
	fi

	echo
	info "--- no proxy configured (bfstop:setup --no-proxy)"
	apply_settings --no-proxy --block-mode=full
	attempt "forged X-Forwarded-For directly to joomla1, no proxy configured" http://joomla1 "$IP_CLIENT_A" "${spoof[@]}"
	attempt "forged X-Forwarded-For through HAProxy, no proxy configured (HAProxy's address is taken)" \
		http://haproxy "$IP_HAPROXY" "${spoof[@]}"

	# Joomla's own idea of the address, with "Behind Load Balancer" on (which
	# the setup assistant asks for where BFStop trusts a proxy): the User
	# Actions Log, with IP logging on
	echo
	info "--- Joomla's User Actions Log with behind_loadbalancer=true (not BFStop)"
	setup > /dev/null
	sql "UPDATE jos_extensions SET params = JSON_SET(IF(params = '' OR params IS NULL, '{}', params), '\$.ip_logging', '1')
		WHERE type = 'component' AND element = 'com_actionlogs'"
	sql "DELETE FROM jos_action_logs"
	failed_logins a http://haproxy 1 "${spoof[@]}" > /dev/null || true
	local logged
	logged="$(sql "SELECT ip_address FROM jos_action_logs WHERE message_language_key = 'PLG_ACTIONLOG_JOOMLA_USER_LOGIN_FAILED' ORDER BY id DESC LIMIT 1")"
	if [ "$logged" = "$FORGED" ]; then
		finding "Joomla itself (not BFStop) logs the forged first X-Forwarded-For entry $FORGED for the failed login in its User Actions Log when behind_loadbalancer is on (Joomla's IpHelper takes the FIRST entry); BFStop's setup assistant recommends switching behind_loadbalancer on wherever BFStop trusts a proxy (ProxyDetector::loadBalancerHint 'switchOn'). BFStop recorded $(recorded_failed | tr '\n' ' ')."
	elif [ -n "$logged" ]; then
		info "Joomla's User Actions Log has $logged for the failed login"
	else
		info "Joomla's User Actions Log has no entry for the failed login (actionlog plugin off?)"
	fi

	# the official joomla image's own Apache configuration (remoteip.conf,
	# which the rig's image switches off): mod_remoteip trusts X-Forwarded-For
	# from every private address
	echo
	info "--- the official joomla image's remoteip.conf switched on (RemoteIPHeader X-Forwarded-For, all private ranges trusted)"
	apply_settings --no-proxy --block-mode=full > /dev/null
	trap 'podman exec "$(c joomla1)" sh -c "a2disconf -q remoteip && apachectl -k graceful" > /dev/null 2>&1 || true' EXIT
	podman exec "$(c joomla1)" sh -c 'a2enconf -q remoteip && apachectl -k graceful' > /dev/null
	sleep 2
	reset_bfstop_state
	local remote scenario
	remote="$(whoami_field a http://joomla1 REMOTE_ADDR -H "X-Forwarded-For: $FORGED")"
	scenario="$(on_client a -sS -H "X-Forwarded-For: $FORGED" http://joomla1/rig-detect.php | sed -n 's/^scenario: //p')"
	failed_logins a http://joomla1 1 -H "X-Forwarded-For: $FORGED" > /dev/null || true
	local recorded
	recorded="$(recorded_failed | tr '\n' ' ' | sed 's/ $//')"
	if [ "$remote" = "$FORGED" ]; then
		finding "with the official joomla image's remoteip.conf, client-a (a private address) sending X-Forwarded-For: $FORGED directly to joomla1 becomes REMOTE_ADDR=$remote; the setup assistant sees scenario $scenario (no header left) and BFStop, set up with --no-proxy as proposed, records $recorded. Any client in a private network (another container, a VPN) chooses its address; public clients can't (their own address isn't trusted). Not BFStop's doing, but worth a line in its docs: on this image, BFStop must stay without proxy settings, and the image's trust of all private ranges is what decides."
	else
		info "with remoteip.conf on, joomla1 sees REMOTE_ADDR=$remote for a forged X-Forwarded-For; BFStop recorded $recorded"
	fi
	podman exec "$(c joomla1)" sh -c 'a2disconf -q remoteip && apachectl -k graceful' > /dev/null
	trap - EXIT
	sleep 2
	remote="$(whoami_field a http://joomla1 REMOTE_ADDR -H "X-Forwarded-For: $FORGED")"
	check "remoteip.conf is off again: joomla1 sees client-a's own address ($remote)" [ "$remote" = "$IP_CLIENT_A" ] || true

	setup > /dev/null
	summary spoof
}

case "${1:-test}" in
	setup) setup ;;
	test) run_tests ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
