# shellcheck shell=bash
# Shared by proxy.sh and the scenario scripts (sourced, never run).

RIG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$RIG_DIR/../.." && pwd)"
SCENARIOS="caddy-tls lb chain spoof tcp-lb cdn blockmodes"
SITE_KEYS="JOOMLA_VERSION JOOMLA_IMAGE RIG_DB RIG_PREPARED BFSTOP_SETUP"

die() { echo "proxy.sh: $*" >&2; exit 1; }

# --- settings -----------------------------------------------------------

# .env (copied from .env.example on first use), then .env.example for what
# .env lacks; a variable already set in the environment wins over both:
#   DATA_DIR=/elsewhere ./proxy.sh up lb
load_env_files() {
	[ -f "$RIG_DIR/.env" ] || cp "$RIG_DIR/.env.example" "$RIG_DIR/.env"
	local file line key value
	# which of the site's settings come from the environment
	local from_env=" "
	for key in $SITE_KEYS; do
		[ -z "${!key+x}" ] || from_env="$from_env$key "
	done
	for file in "$RIG_DIR/.env" "$RIG_DIR/.env.example"; do
		while IFS= read -r line || [ -n "$line" ]; do
			case "$line" in ''|'#'*) continue ;; esac
			key="${line%%=*}"
			value="${line#*=}"
			[[ "$key" =~ ^[A-Z_][A-Z0-9_]*$ ]] || continue
			if [ -z "${!key+x}" ]; then
				export "$key=$value"
			fi
		done < "$file"
	done
	case "$DATA_DIR" in /*) ;; *) DATA_DIR="$RIG_DIR/${DATA_DIR#./}" ;; esac
	mkdir -p "$DATA_DIR"
	DATA_DIR="$(cd "$DATA_DIR" && pwd -P)"
	# the site which "site" or "prepare" made: its versions and database win
	# over .env, until "reset" (a variable of the environment wins over both)
	if [ -f "$DATA_DIR/.site" ]; then
		while IFS='=' read -r key value; do
			case "$from_env" in *" $key "*) continue ;; esac
			case " $SITE_KEYS " in *" $key "*) export "$key=$value" ;; esac
		done < "$DATA_DIR/.site"
	fi
	HOST_UID="$(id -u)"
	HOST_GID="$(id -g)"
	export DATA_DIR HOST_UID HOST_GID
	SUBNET="$RIG_NET.0/24"
	IP_CADDY="$RIG_NET.10" IP_HAPROXY="$RIG_NET.11" IP_HAPROXY_TCP="$RIG_NET.12" IP_CDN="$RIG_NET.13"
	IP_JOOMLA1="$RIG_NET.21" IP_JOOMLA2="$RIG_NET.22" IP_CLIENT_A="$RIG_NET.101" IP_CLIENT_B="$RIG_NET.102"
}

# --- containers ---------------------------------------------------------

c() { echo "$COMPOSE_PROJECT_NAME-$1"; }

compose_cmd() {
	if command -v podman-compose > /dev/null; then
		echo podman-compose
	elif podman compose version > /dev/null 2>&1; then
		echo "podman compose"
	else
		die "no compose provider: install podman-compose (e.g. apt install podman-compose, or pipx install podman-compose)"
	fi
}

# compose SCENARIO ARGS... (SCENARIO empty: the base only)
compose() {
	local scenario="$1"
	shift
	local files=(-f "$RIG_DIR/compose.yml")
	[ -n "$scenario" ] && files+=(-f "$RIG_DIR/scenarios/$scenario.compose.yml")
	[ "${RIG_DB:-}" = "pgsql" ] && files+=(-f "$RIG_DIR/compose-postgres.yml")
	# every variable is exported by load_env_files; podman-compose 1.0 would
	# let .env win over them (and so over the Joomla version of "site")
	# shellcheck disable=SC2046
	(cd "$RIG_DIR" && $(compose_cmd) --env-file /dev/null -p "$COMPOSE_PROJECT_NAME" "${files[@]}" "$@")
}

running() { [ "$(podman inspect -f '{{.State.Running}}' "$(c "$1")" 2>/dev/null)" = "true" ]; }

# a command in a Joomla node (default joomla1), as your UID, in the Joomla root
jexec_on() {
	local node="$1"
	shift
	podman exec -u "$HOST_UID:$HOST_GID" -e HOME=/tmp -w /var/www/html "$(c "$node")" "$@"
}
jexec() { jexec_on joomla1 "$@"; }
# Joomla's command line: jcli bfstop:status
jcli() { jexec php cli/joomla.php "$@"; }

# SQL on the site's database: sql "SELECT ..." (tab-separated, no headers),
# sql_table "SELECT ..." (a table with headers)
is_pgsql() { [ "${RIG_DB:-}" = "pgsql" ]; }
sql() {
	if is_pgsql; then
		podman exec -i "$(c postgres)" psql -U postgres -d "$DB_NAME" -q -t -A -F $'\t' -v ON_ERROR_STOP=1 -c "$1"
	else
		podman exec -i "$(c db)" mariadb -uroot -p"$DB_ROOT_PASSWORD" -N -B "$DB_NAME" -e "$1"
	fi
}
sql_table() {
	if is_pgsql; then
		podman exec -i "$(c postgres)" psql -U postgres -d "$DB_NAME" -v ON_ERROR_STOP=1 -c "$1"
	else
		podman exec -i "$(c db)" mariadb -uroot -p"$DB_ROOT_PASSWORD" -t "$DB_NAME" -e "$1"
	fi
}
# the version in an extension's manifest_cache, as SQL
sql_manifest_version() {
	if is_pgsql; then
		echo "manifest_cache::json->>'version'"
	else
		echo "JSON_UNQUOTE(JSON_EXTRACT(manifest_cache, '\$.version'))"
	fi
}

# curl in a client container: on_client a -sS https://bfstop.test/
on_client() {
	local which="$1"
	shift
	podman exec "$(c "client-$which")" curl "$@"
}

# --- assertions ---------------------------------------------------------

N_PASS=0 N_FAIL=0 N_FINDING=0
pass() { N_PASS=$((N_PASS + 1)); printf 'PASS     %s\n' "$*"; }
fail() { N_FAIL=$((N_FAIL + 1)); printf 'FAIL     %s\n' "$*"; }
finding() { N_FINDING=$((N_FINDING + 1)); printf 'FINDING  %s\n' "$*"; }
info() { printf 'INFO     %s\n' "$*"; }
# indented evidence: some_command | evidence
evidence() { sed 's/^/         | /'; }
# check DESCRIPTION CONDITION... : PASS or FAIL
check() {
	local what="$1"
	shift
	if "$@"; then pass "$what"; else fail "$what"; return 1; fi
}
# all_of A B ...: true if every argument is "y" (for check: several conditions)
all_of() {
	local v
	for v in "$@"; do [ "$v" = "y" ] || return 1; done
}
is() { [ "$1" = "$2" ] && echo y || echo n; }
summary() {
	echo "-- $1: $N_PASS passed, $N_FAIL failed, $N_FINDING findings"
	[ "$N_FAIL" -eq 0 ]
}

# --- BFStop -------------------------------------------------------------

BFSTOP_TABLES="failedlogin bannedip unblock unblock_token offence knownip username_stats dnscache"

# empties BFStop's tables (blocks, failed logins, ...) and its log, and takes
# the block section out of .htaccess: every test starts from nothing
reset_bfstop_state() {
	# only the tables the installed version has (1.x has fewer, none without BFStop)
	local t existing
	existing="$(sql "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()
		AND table_name LIKE 'jos\\_bfstop\\_%'" 2> /dev/null || true)"
	for t in $BFSTOP_TABLES; do
		if echo "$existing" | grep -qx "jos_bfstop_$t"; then
			sql "TRUNCATE TABLE jos_bfstop_$t"
		fi
	done
	local root
	for root in "$DATA_DIR/joomla" "$DATA_DIR/joomla2"; do
		[ -d "$root" ] || continue
		rm -f "$root/administrator/logs/plg_system_bfstop.log.php" "$root/administrator/logs/plg_system_bfstop.1.log.php"
		# the warning about requests which didn't come through the proxy is
		# written once an hour per address (IpHelper::directRequestWarningFile)
		rm -f "$root"/tmp/bfstop-proxywarning-*.stamp
		if [ -f "$root/.htaccess" ]; then
			sed -i '/BFStop Blocks/,/BFStop Blocks/d' "$root/.htaccess"
		fi
	done
}

# Applies proxy settings with the console command, as an administrator
# would (bfstop:setup ARGS...), then the settings the tests need to be
# deterministic - stored the way IntegrationTestCase::setSettings stores
# them, as the console command has no options for them:
#   blockNumber 3 and no risk signals (the risk score lowers the number of
#   failed logins before a block, depending on user agent and username),
#   no notifications, log level INFO (64).
#
# What is installed decides (see BFSTOP_INSTALL): no BFStop - nothing; 1.x,
# which has neither the console command nor proxy settings - its plugin is
# enabled with the same thresholds; BFSTOP_SETUP=0 - BFStop's settings are
# left alone (to go through a first install or an update by hand).
apply_settings() {
	local version
	version="$(bfstop_version)"
	if [ -z "$version" ]; then
		echo "settings: BFStop is not installed - BFStop's settings skipped"
		return 0
	fi
	if [ "${BFSTOP_SETUP:-1}" = "0" ]; then
		echo "settings: BFSTOP_SETUP=0 - BFStop $version's settings left as they are"
		return 0
	fi
	case "$version" in
		1.*) apply_settings_1x "$@"; return 0 ;;
	esac
	echo "settings: php cli/joomla.php bfstop:setup $*"
	jcli bfstop:setup "$@" -n | grep -v '^ *$' | evidence
	sql "UPDATE jos_extensions SET params = JSON_SET(params,
		'\$.blockNumber', '3', '\$.blockDuration', '1440',
		'\$.riskKnownIpEnabled', '0', '\$.riskCommonUsernameEnabled', '0', '\$.riskUserAgentEnabled', '0',
		'\$.riskGeoEnabled', '0', '\$.riskReverseDnsEnabled', '0', '\$.accountAttackEnabled', '0',
		'\$.notifyBlockedUser', '0', '\$.notifyFailedNumber', '0', '\$.emailaddress', '',
		'\$.logLevel', '64')
		WHERE type = 'component' AND element = 'com_bfstop'"
	show_settings
}

# BFStop 1.x: its settings are the system plugin's params, and it has no
# proxy settings (it takes the first public address of the forwarding
# headers, else REMOTE_ADDR). Enables the plugin (1.x installs it
# disabled) with blockNumber 3, no delays, the blocking mode of
# --block-mode=htaccess as useHtaccess; the proxy options are ignored.
apply_settings_1x() {
	local htaccess=0 option
	for option in "$@"; do
		[ "$option" = "--block-mode=htaccess" ] && htaccess=1
	done
	echo "settings: BFStop $(bfstop_version) has no proxy settings (ignored: $*): enabling its plugin, blockNumber 3, no delays, useHtaccess $htaccess"
	sql "UPDATE jos_extensions SET enabled = 1, params = JSON_SET(IF(params IS NULL OR params = '', '{}', params),
		'\$.blockEnabled', '1', '\$.useHtaccess', '$htaccess', '\$.blockNumber', '3', '\$.blockDuration', '1440',
		'\$.delayDuration', '0', '\$.adaptiveDelay', '0', '\$.notifyBlockedUser', '0', '\$.notifyFailedNumber', '0',
		'\$.emailaddress', '', '\$.logLevel', '64')
		WHERE type = 'plugin' AND folder = 'system' AND element = 'bfstop'"
	sql "SELECT CONCAT('settings: plugin enabled=', enabled, ' params=', params) FROM jos_extensions
		WHERE type = 'plugin' AND folder = 'system' AND element = 'bfstop'"
}

# the version of the installed BFStop package (empty: none), and of the checkout
bfstop_version() {
	sql "SELECT $(sql_manifest_version) FROM jos_extensions
		WHERE type = 'package' AND element = 'pkg_bfstop'" 2> /dev/null || true
}
checkout_version() { sed -n 's:.*<version>\(.*\)</version>.*:\1:p' "$REPO_DIR/package/pkg_bfstop.xml" | head -n 1; }

show_settings() {
	sql "SELECT CONCAT('settings: useProxy=', IFNULL(JSON_UNQUOTE(JSON_EXTRACT(params, '\$.useProxy')), '-'),
		' header=', IFNULL(JSON_UNQUOTE(JSON_EXTRACT(params, '\$.proxyHeaderSource')), '-'),
		' trusted=\"', IFNULL(JSON_UNQUOTE(JSON_EXTRACT(params, '\$.proxyIpAddress')), ''), '\"',
		' blockMode=', IFNULL(JSON_UNQUOTE(JSON_EXTRACT(params, '\$.blockMode')), '-'),
		' blockNumber=', IFNULL(JSON_UNQUOTE(JSON_EXTRACT(params, '\$.blockNumber')), '-'),
		' htaccessPath=\"', IFNULL(JSON_UNQUOTE(JSON_EXTRACT(params, '\$.htaccessPath')), ''), '\"')
		FROM jos_extensions WHERE type = 'component' AND element = 'com_bfstop'"
	echo "joomla: $(grep -oE 'public \$(behind_loadbalancer|force_ssl) = [^;]*' "$DATA_DIR/joomla/configuration.php" | sed 's/public \$//; s/ = /=/' | tr '\n' ' ')"
}

# Joomla's own settings: joomla_config behind_loadbalancer=true force_ssl=2
# Written into configuration.php directly, not with "config:set": that only
# changes options the file already has (the CLI installer doesn't write
# behind_loadbalancer), and "config:set force_ssl=2" fails on Joomla 6.2.0
# (it checks https://<host>/ first, and its error handling calls
# setUserState(), which the ConsoleApplication doesn't have). Values: true,
# false and numbers as they are, anything else as a string. Applied to every
# Joomla root of the rig (joomla2 may have its own, see blockmodes).
joomla_config() {
	local option key value file
	for file in "$DATA_DIR/joomla/configuration.php" "$DATA_DIR/joomla2/configuration.php"; do
		[ -f "$file" ] || continue
		for option in "$@"; do
			key="${option%%=*}"
			value="${option#*=}"
			[[ "$value" =~ ^(true|false|[0-9]+)$ ]] || value="'$value'"
			if grep -q "public \$$key = " "$file"; then
				sed -i "s|^\(\tpublic \$$key = \).*;\$|\1$value;|" "$file"
			else
				sed -i "\$s/^}\$/\tpublic \$$key = $value;\n}/" "$file"
			fi
		done
	done
}

# the addresses of BFStop's failed logins / blocks, one per line, sorted
recorded_failed() { sql "SELECT DISTINCT ipaddress FROM jos_bfstop_failedlogin ORDER BY ipaddress"; }
recorded_blocks() { sql "SELECT DISTINCT ipaddress FROM jos_bfstop_bannedip ORDER BY ipaddress"; }

# failed logins: failed_logins CLIENT BASE_URL COUNT [curl options...]
# (wrong password for the normal user), prints lib/login.sh's lines
failed_logins() {
	local which="$1" base="$2" count="$3"
	shift 3
	podman exec "$(c "client-$which")" /rig/login.sh "$base" "$USER_USERNAME" "wrong-password" "$count" "$@"
}

# BFStop's log lines matching a pattern (grep -E), of every node's root
bfstop_log() {
	cat "$DATA_DIR"/joomla/administrator/logs/plg_system_bfstop.log.php \
		"$DATA_DIR"/joomla2/administrator/logs/plg_system_bfstop.log.php 2> /dev/null | grep -E "$1" || true
}

# the evidence for a failure: what the node saw, what BFStop recorded, its log
show_evidence() {
	local which="${1:-a}" url="${2:-}"
	shift 2 || true
	if [ -n "$url" ]; then
		echo "whoami.php as seen by the node (client-$which -> $url):"
		on_client "$which" -sS "$@" "$url/whoami.php" 2>&1 | evidence
	fi
	echo "recorded failed logins / blocks:"
	sql_table "SELECT ipaddress, username, logtime, origin, handled FROM jos_bfstop_failedlogin ORDER BY id" | evidence
	sql_table "SELECT ipaddress, crdate, duration, attempts FROM jos_bfstop_bannedip ORDER BY id" | evidence
	echo "BFStop log (last lines):"
	tail -n 15 "$DATA_DIR/joomla/administrator/logs/plg_system_bfstop.log.php" 2>/dev/null | evidence || true
}

# whoami_field CLIENT URL FIELD [curl options...]: one line of whoami.php
whoami_field() {
	local which="$1" url="$2" field="$3"
	shift 3
	on_client "$which" -sS "$@" "$url/whoami.php" | sed -n "s/^$field: //p"
}
