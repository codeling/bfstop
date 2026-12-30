#!/usr/bin/env bash
#
# The proxy test rig: BFStop behind reverse proxies and load balancers, in
# rootless podman. See README.md.
#
#   ./proxy.sh up <scenario>      start a scenario (installs Joomla on first use)
#   ./proxy.sh site <joomla> [none|previous|checkout|<zip>] [--topology=..] [--db=pgsql]
#                                 a fresh site, e.g. "site 4.4 previous", "site 6.2"
#   ./proxy.sh prepare [<case>]   a fresh site as a case of the 2.0 test checklist
#                                 (h1...h14) starts from; without a case: the list
#   ./proxy.sh sef on|off         Joomla's search engine friendly URLs
#   ./proxy.sh menu on|off        menu items for password reset and username reminder
#   ./proxy.sh language <tag>     the administrator's language
#   ./proxy.sh down               stop it (keeps the site and the database)
#   ./proxy.sh reset              stop and wipe the site, the database and the CA
#   ./proxy.sh status             containers, addresses, URLs, credentials
#   ./proxy.sh sync               copy plugin/component/library from the checkout into the site
#   ./proxy.sh client <a|b> <curl args...>   curl inside a client container
#   ./proxy.sh logs <service|bfstop>         a container's log, or BFStop's log file
#   ./proxy.sh blocks             BFStop's tables: blocks, failed logins, known addresses
#   ./proxy.sh test <scenario|all>           run a scenario's assertions
#   ./proxy.sh build              rebuild the rig's images
#   ./proxy.sh cli <args...>      php cli/joomla.php <args...> on joomla1
#   ./proxy.sh install [checkout|previous|<zip>] [--web] [--url=<url>]
#                                 install or update BFStop in the running site (CLI,
#                                 or --web: uploaded in the backend through the proxy)
#   ./proxy.sh fail <a|b|browser> [count] [url]  failed logins of a client (default 1,
#                                 http(s)://bfstop.test); browser: from your browser's address
#   ./proxy.sh unblock <address>  lift the blocks of an address (bfstop:unblock, or SQL for 1.x)
#
# What the first "up" (after a reset) installs: BFSTOP_INSTALL=checkout
# (default), previous (1.5.2, verified), none, or a zip; BFSTOP_SETUP=0 leaves
# BFStop's setup and settings alone (see README.md, "First install and update").
#
# Scenarios: caddy-tls lb chain spoof tcp-lb cdn blockmodes (and, without
# checks, direct and nginx)
set -euo pipefail

# shellcheck source=lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
load_env_files
# shellcheck source=lib/conditions.sh
. "$RIG_DIR/lib/conditions.sh"

STATE_FILE="$DATA_DIR/.scenario"
current_scenario() { cat "$STATE_FILE" 2>/dev/null || true; }

# --- checks -------------------------------------------------------------

preflight() {
	command -v podman > /dev/null || die "podman is not installed"
	local rootless backend
	rootless="$(podman info --format '{{.Host.Security.Rootless}}')"
	backend="$(podman info --format '{{.Host.NetworkBackend}}')"
	[ "$rootless" = "true" ] || echo "proxy.sh: warning: podman is not running rootless; the rig is meant for rootless podman" >&2
	[ "$backend" = "netavark" ] || die "podman's network backend is '$backend': the rig needs netavark (fixed addresses and name resolution between containers through aardvark-dns). Set network_backend = \"netavark\" in ~/.config/containers/containers.conf and run 'podman system reset' (this deletes all your containers and images)."
	compose_cmd > /dev/null
	local fs
	fs="$(findmnt -no FSTYPE -T "$DATA_DIR" 2>/dev/null || stat -f -c %T "$DATA_DIR")"
	case "$fs" in
		vboxsf|fuse*|nfs*|cifs|smb*)
			die "DATA_DIR ($DATA_DIR) is on a '$fs' filesystem: rootless containers can't use it as a writable web root. Set DATA_DIR in .env (or the environment) to a directory on a local filesystem." ;;
	esac
}

ensure_images() {
	local force="${1:-}"
	if [ -n "$force" ] || ! podman image exists "localhost/bfstop-proxy-client:3.24.4-r2"; then
		podman build -t "localhost/bfstop-proxy-client:3.24.4-r2" "$RIG_DIR/images/client"
	fi
	if [ -n "$force" ] || ! podman image exists "localhost/bfstop-proxy-joomla:$JOOMLA_VERSION"; then
		podman build --build-arg "JOOMLA_IMAGE=$JOOMLA_IMAGE" -t "localhost/bfstop-proxy-joomla:$JOOMLA_VERSION" "$RIG_DIR/images/joomla"
	fi
}

# The containers never mount the checkout itself (it may be on a shared
# folder they can't read): a copy for the package build in DATA_DIR/src,
# and the rig's configuration and client scripts in DATA_DIR/rig.
stage() {
	mkdir -p "$DATA_DIR"/{joomla,cache,ca,caddy,src,rig,packages}
	# replaced in place, never removed: running containers have these
	# directories mounted, and a removed one stays empty for them
	find "$DATA_DIR/src" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
	tar -C "$REPO_DIR" --exclude=./.git --exclude=./vendor --exclude=./build --exclude='*.zip' \
		--exclude=./tests/proxy/data -cf - . | tar -C "$DATA_DIR/src" -xmf -
	mkdir -p "$DATA_DIR/rig/lib" "$DATA_DIR/rig/config"
	cp -r "$RIG_DIR/lib/." "$DATA_DIR/rig/lib/"
	cp -r "$RIG_DIR/config/." "$DATA_DIR/rig/config/"
	chmod -R a+rX "$DATA_DIR/rig"
}

wait_db() {
	local i
	for i in $(seq 90); do
		if is_pgsql; then
			# over TCP, as below
			podman exec "$(c postgres)" pg_isready -q -h 127.0.0.1 -U postgres -d "$DB_NAME" && return 0
			sleep 1
			continue
		fi
		# over TCP: on its first start, the image initialises the database
		# with a temporary server that only listens on the socket
		if podman exec "$(c db)" mariadb -h 127.0.0.1 --protocol=TCP -uroot -p"$DB_ROOT_PASSWORD" \
			-e 'SELECT 1' "$DB_NAME" > /dev/null 2>&1; then
			return 0
		fi
		sleep 1
	done
	podman logs --tail 30 "$(c "$(is_pgsql && echo postgres || echo db)")" >&2
	die "the database did not come up"
}

# fails with the log of a container which exited right after the start
# (a configuration error of a proxy, say)
check_running() {
	sleep 2
	local name bad=""
	for name in $(podman ps -a --filter "name=^$COMPOSE_PROJECT_NAME-" --filter status=exited --format '{{.Names}}'); do
		echo "== $name exited:" >&2
		podman logs --tail 15 "$name" >&2
		bad="$bad $name"
	done
	[ -z "$bad" ] || die "containers exited:$bad"
}

# Joomla is installed (BFStop may not be, see BFSTOP_INSTALL)
installed() { [ -f "$DATA_DIR/joomla/configuration.php" ]; }

# a package argument as lib/package.sh takes it: checkout, previous, or a
# zip, which is copied to DATA_DIR/packages (mounted as /packages)
package_arg() {
	case "$1" in
		checkout|previous|none) echo "$1" ;;
		*)
			[ -f "$1" ] || die "no such package: $1 (checkout, previous, none or a zip)"
			mkdir -p "$DATA_DIR/packages"
			cp "$1" "$DATA_DIR/packages/"
			echo "/packages/$(basename "$1")"
			;;
	esac
}

init_site() {
	local install
	install="$(package_arg "${BFSTOP_INSTALL:-checkout}")"
	echo "== Installing Joomla $JOOMLA_VERSION into $DATA_DIR/joomla, BFStop: $install (BFSTOP_SETUP=${BFSTOP_SETUP:-1})"
	podman exec -u "$HOST_UID:$HOST_GID" -w /var/www/html \
		-e BFSTOP_INSTALL="$install" -e BFSTOP_SETUP="${BFSTOP_SETUP:-1}" \
		-e RIG_DB="${RIG_DB:-mysql}" -e JOOMLA_VERSION -e DB_ROOT_PASSWORD -e DB_NAME \
		-e ADMIN_USERNAME -e ADMIN_PASSWORD -e ADMIN_EMAIL -e USER_USERNAME -e USER_PASSWORD -e USER_EMAIL \
		"$(c joomla1)" bash /rig/init.sh
}

copy_whoami() {
	local root
	for root in "$DATA_DIR/joomla" "$DATA_DIR/joomla2"; do
		[ -f "$root/configuration.php" ] && cp "$RIG_DIR"/www/*.php "$root/"
	done
	return 0
}

export_ca() {
	running caddy || return 0
	local root="$DATA_DIR/caddy/caddy/pki/authorities/local/root.crt" i
	for i in $(seq 30); do
		[ -s "$root" ] && break
		sleep 1
	done
	[ -s "$root" ] || die "Caddy did not create its local CA ($root)"
	cp "$root" "$DATA_DIR/ca/root.crt"
}

# --- commands -----------------------------------------------------------

# Joomla's options behind the proxies of a scenario
topology_config() {
	case "$1" in
		direct|tcp-lb) joomla_config behind_loadbalancer=false force_ssl=0 ;;
		caddy-tls) joomla_config behind_loadbalancer=true force_ssl=2 ;;
		*) joomla_config behind_loadbalancer=true force_ssl=0 ;;
	esac
}

cmd_up() {
	local scenario="${1:?usage: proxy.sh up <scenario>}"
	[ -f "$RIG_DIR/scenarios/$scenario.compose.yml" ] || die "no scenario '$scenario' (one of: $SCENARIOS)"
	preflight
	ensure_images
	local current
	current="$(current_scenario)"
	# always from fresh containers (the site and the database stay): a
	# scenario's containers are those of its compose files, and a test may
	# have replaced one (blockmodes replaces joomla2)
	if [ -n "$current" ]; then
		echo "== Stopping scenario $current"
		compose "$current" down > /dev/null 2>&1 || true
	fi
	stage
	echo "== Starting scenario $scenario"
	compose "$scenario" up -d
	echo "$scenario" > "$STATE_FILE"
	check_running
	wait_db
	if ! installed; then
		init_site
	fi
	copy_whoami
	export_ca
	if [ -n "${RIG_PREPARED:-}" ]; then
		# a site of "site" or "prepare": keep BFStop's data and settings,
		# only Joomla's options follow the topology
		topology_config "$scenario"
	else
		# (the test applies the settings itself)
		[ -n "${RIG_SKIP_SETUP:-}" ] || "$RIG_DIR/scenarios/$scenario.sh" setup
	fi
	echo "== Scenario $scenario is up"
	cmd_status_short
}

cmd_down() {
	local current
	current="$(current_scenario)"
	compose "$current" down
	rm -f "$STATE_FILE"
}

cmd_reset() {
	local current
	current="$(current_scenario)"
	compose "$current" down -v > /dev/null 2>&1 || true
	podman volume rm -f "${COMPOSE_PROJECT_NAME}_db-data" "${COMPOSE_PROJECT_NAME}_pg-data" > /dev/null 2>&1 || true
	# podman unshare: files a container created under another UID of your
	# user namespace (e.g. the database's) can be removed without sudo
	podman unshare rm -rf "$DATA_DIR/joomla" "$DATA_DIR/joomla2" "$DATA_DIR/caddy" "$DATA_DIR/ca" \
		"$DATA_DIR/src" "$DATA_DIR/rig" "$STATE_FILE" "$DATA_DIR/.site"
	# the next site takes .env's versions and MariaDB again
	unset RIG_DB RIG_PREPARED
	echo "Reset: site, database and CA removed (the download cache in $DATA_DIR/cache is kept)."
}

cmd_status_short() {
	echo "Browse (from this machine): http://bfstop.test:$HTTP_PORT/ and https://bfstop.test:$HTTPS_PORT/ (caddy scenarios),"
	echo "  with '127.0.0.1 bfstop.test' in /etc/hosts. Admin: /administrator/, $ADMIN_USERNAME / $ADMIN_PASSWORD"
}

cmd_status() {
	echo "Scenario: $(current_scenario || true)"
	echo "Site:     Joomla $JOOMLA_VERSION, ${RIG_DB:-mysql}${RIG_PREPARED:+, made by '$RIG_PREPARED'}"
	echo "Data:     $DATA_DIR"
	echo "BFStop:   $(bfstop_version 2> /dev/null || true) (checkout: $(checkout_version))"
	echo "Network:  ${COMPOSE_PROJECT_NAME}_rig ($SUBNET)"
	local name
	printf '%-28s %-16s %s\n' CONTAINER ADDRESS STATUS
	for name in $(podman ps -a --filter "name=^$COMPOSE_PROJECT_NAME-" --format '{{.Names}}' | sort); do
		printf '%-28s %-16s %s\n' "$name" \
			"$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$name")" \
			"$(podman inspect -f '{{.State.Status}}' "$name")"
	done
	cat <<EOF

Inside the rig (what the tests use, from the client containers):
  http://bfstop.test/, https://bfstop.test/ (the scenario's front proxy)
  http://joomla1/, http://joomla2/ (the nodes, bypassing the proxies)
  .../whoami.php shows what a node sees; ./proxy.sh client a -sS http://bfstop.test/whoami.php
Users (dev only):
  administrator  $ADMIN_USERNAME / $ADMIN_PASSWORD
  frontend user  $USER_USERNAME / $USER_PASSWORD
Database: ./proxy.sh blocks, or podman exec -it $(c db) mariadb -uroot -p$DB_ROOT_PASSWORD $DB_NAME
EOF
	cmd_status_short
}

cmd_sync() {
	local version
	version="$(bfstop_version)"
	[ "$version" = "$(checkout_version)" ] ||
		die "the site has BFStop '${version:-none}', the checkout is $(checkout_version): sync only updates an installation of the checkout's version (./proxy.sh install checkout first)"
	local root
	for root in "$DATA_DIR/joomla" "$DATA_DIR/joomla2"; do
		[ -f "$root/configuration.php" ] || continue
		echo "== Syncing the checkout into $root"
		"$REPO_DIR/plugin/deploy.sh" "$root" > /dev/null
		"$REPO_DIR/component/deploy.sh" "$root" > /dev/null
		mkdir -p "$root/libraries/bfstop"
		cp -r "$REPO_DIR/library/src" "$REPO_DIR/library/bfstop.xml" "$root/libraries/bfstop/"
		local group
		for group in console task quickicon; do
			mkdir -p "$root/plugins/$group/bfstop"
			cp -r "$REPO_DIR/$group/src" "$REPO_DIR/$group/services" "$REPO_DIR/$group/script.php" \
				"$REPO_DIR/$group/bfstop.xml" "$root/plugins/$group/bfstop/"
			local dir
			for dir in "$REPO_DIR/$group/language"/*/; do
				mkdir -p "$root/administrator/language/$(basename "$dir")"
				cp "$dir"*.ini "$root/administrator/language/$(basename "$dir")/"
			done
		done
		cp "$RIG_DIR"/www/*.php "$root/"
	done
	echo "Synced (no database changes: after a schema change, ./proxy.sh reset)."
}

cmd_client() {
	local which="${1:?usage: proxy.sh client <a|b> <curl args...>}"
	shift
	case "$which" in a|b) ;; *) die "client is a or b" ;; esac
	on_client "$which" "$@"
}

cmd_logs() {
	local service="${1:?usage: proxy.sh logs <service|bfstop>}"
	if [ "$service" = "bfstop" ]; then
		cat "$DATA_DIR/joomla/administrator/logs/plg_system_bfstop.log.php"
	else
		podman logs "$(c "$service")"
	fi
}

cmd_blocks() {
	echo "== Blocks (jos_bfstop_bannedip, with lifted ones from jos_bfstop_unblock)"
	# b.*: 1.x's table has fewer columns
	sql_table "SELECT b.*, CASE WHEN u.block_id IS NULL THEN '' ELSE 'lifted' END AS unblocked FROM jos_bfstop_bannedip b
		LEFT JOIN jos_bfstop_unblock u ON u.block_id = b.id ORDER BY b.id"
	echo "== Failed logins (jos_bfstop_failedlogin, newest 30)"
	sql_table "SELECT * FROM (SELECT id, ipaddress, username, logtime, origin, handled FROM jos_bfstop_failedlogin
		ORDER BY id DESC LIMIT 30) f ORDER BY id"
	echo "== Known addresses (jos_bfstop_knownip)"
	sql_table "SELECT ipaddress, username, first_success, last_success FROM jos_bfstop_knownip ORDER BY id"
	echo "== Offences (jos_bfstop_offence)"
	sql_table "SELECT * FROM jos_bfstop_offence"
	echo "== Allow list (jos_bfstop_allowlist)"
	sql_table "SELECT * FROM jos_bfstop_allowlist"
	echo "== BFStop log ($DATA_DIR/joomla/administrator/logs/plg_system_bfstop.log.php, last 20 lines)"
	tail -n 20 "$DATA_DIR/joomla/administrator/logs/plg_system_bfstop.log.php" 2>/dev/null || echo "(no log yet)"
}

# curl's --cacert for Caddy's CA, where there is one
cacert() { [ -s "$DATA_DIR/ca/root.crt" ] && echo "--cacert /ca/root.crt" || true; }

# the front URL of the running scenario
front_url() { if running caddy; then echo https://bfstop.test; else echo http://bfstop.test; fi; }

cmd_install() {
	local what=checkout web="" url=""
	local arg
	for arg in "$@"; do
		case "$arg" in
			--web) web=1 ;;
			--url=*) url="${arg#--url=}" ;;
			-*) die "unknown option $arg" ;;
			*) what="$arg" ;;
		esac
	done
	running joomla1 || die "no scenario is running: ./proxy.sh up <scenario> first"
	[ -n "$url" ] || url="$(front_url)"
	stage
	local before package
	before="$(bfstop_version)"
	package="$(podman exec -u "$HOST_UID:$HOST_GID" -w /var/www/html "$(c joomla1)" bash /rig/package.sh "$(package_arg "$what")")"
	echo "== BFStop ${before:-not installed} -> $(basename "$package") ($([ -n "$web" ] && echo "uploaded in the backend through $url as client-a" || echo "extension:install on joomla1"))"
	if [ -n "$web" ]; then
		# shellcheck disable=SC2046
		podman exec "$(c client-a)" /rig/admin-install.sh "$url" "$ADMIN_USERNAME" "$ADMIN_PASSWORD" "$package" \
			$(cacert)
	else
		jcli extension:install --path="$package" -n
	fi
	echo "== Now: BFStop $(bfstop_version)"
	sql_table "SELECT type, folder, element, enabled, $(sql_manifest_version) AS version
		FROM jos_extensions WHERE element IN ('bfstop', 'com_bfstop', 'pkg_bfstop', 'lib_bfstop') ORDER BY type, folder"
	if jcli list 2> /dev/null | grep -q 'bfstop:status'; then
		jcli bfstop:status || true
	fi
	copy_whoami
}

# lifts the blocks of an address: bfstop:unblock (2.x), or as BFStop's
# README says for sites without the command line (1.x has no command)
cmd_unblock() {
	local address="${1:?usage: proxy.sh unblock <address>}"
	if jcli list 2> /dev/null | grep -q 'bfstop:unblock'; then
		jcli bfstop:unblock "$address" -n
	else
		sql "INSERT INTO jos_bfstop_unblock (block_id, source, crdate) SELECT id, 0, CURRENT_TIMESTAMP
			FROM jos_bfstop_bannedip WHERE ipaddress = '$address' AND id NOT IN (SELECT block_id FROM jos_bfstop_unblock)"
		echo "Lifted the blocks of $address in the database (BFStop $(bfstop_version) has no bfstop:unblock; with .htaccess blocking, take it out of the file too)"
	fi
}

cmd_fail() {
	local which="${1:?usage: proxy.sh fail <a|b|browser> [count] [url]}" count="${2:-1}" url="${3:-}" via=()
	[ -n "$url" ] || url="$(front_url)"
	# through the forward proxy: the address of your browser
	if [ "$which" = "browser" ]; then
		which=a
		via=(-x http://browser:3128)
	fi
	# shellcheck disable=SC2046
	failed_logins "$which" "$url" "$count" "${via[@]}" $(cacert)
}

cmd_test() {
	local what="${1:?usage: proxy.sh test <scenario|all>}" list scenario failed=""
	if [ "$what" = "all" ]; then list="$SCENARIOS"; else list="$what"; fi
	[ -z "${RIG_PREPARED:-}" ] || die "the site was made by '$RIG_PREPARED', the tests would overwrite it: ./proxy.sh reset first"
	for scenario in $list; do
		if [ ! -x "$RIG_DIR/scenarios/$scenario.sh" ]; then
			echo "== $scenario: not implemented yet, skipped"
			continue
		fi
		echo "== Starting $scenario (output in $DATA_DIR/up.log)"
		if ! RIG_SKIP_SETUP=1 cmd_up "$scenario" > "$DATA_DIR/up.log" 2>&1; then
			tail -n 30 "$DATA_DIR/up.log" | evidence
			failed="$failed $scenario"
			continue
		fi
		local version try
		for try in 1 2 3 4 5; do
			version="$(bfstop_version)"
			[ -n "$version" ] && break
			sleep 2
		done
		if [ -z "$version" ]; then
			echo "   (the database answered: $(sql "SELECT JSON_UNQUOTE(JSON_EXTRACT(manifest_cache, '\$.version'))
				FROM jos_extensions WHERE type = 'package' AND element = 'pkg_bfstop'" 2>&1 | tr '\n' ' '))"
		fi
		if [ "$version" != "$(checkout_version)" ]; then
			echo "== $scenario: NOT TESTED - the site has BFStop '${version:-none}', the tests are for the checkout's $(checkout_version) (./proxy.sh install checkout, or reset)"
			failed="$failed $scenario"
			continue
		fi
		echo "== Testing $scenario"
		# the tests apply their settings, whatever .env says
		export BFSTOP_SETUP=1
		if ! "$RIG_DIR/scenarios/$scenario.sh" test; then
			failed="$failed $scenario"
		fi
	done
	if [ -n "$failed" ]; then
		echo "FAILED:$failed"
		return 1
	fi
	echo "All tested scenarios passed (see FINDING lines for what they found)."
}

main() {
	local command="${1:-}"
	shift || true
	case "$command" in
		up) cmd_up "$@" ;;
		site) cmd_site "$@" ;;
		prepare) cmd_prepare "$@" ;;
		sef) cmd_sef "$@" ;;
		menu) cmd_menu "$@" ;;
		language) cmd_language "$@" ;;
		down) cmd_down ;;
		reset) cmd_reset ;;
		status) cmd_status ;;
		sync) cmd_sync ;;
		client) cmd_client "$@" ;;
		logs) cmd_logs "$@" ;;
		blocks) cmd_blocks ;;
		test) cmd_test "$@" ;;
		build) preflight; ensure_images force ;;
		cli) jcli "$@" ;;
		install) cmd_install "$@" ;;
		fail) cmd_fail "$@" ;;
		unblock) cmd_unblock "$@" ;;
		*) awk 'NR > 2 && /^#/ { sub(/^# ?/, ""); print; next } NR > 2 { exit }' "$0"; [ -z "$command" ] || exit 2 ;;
	esac
}

main "$@"
