# shellcheck shell=bash
# The initial conditions of the manual test checklist for 2.0.0
# (https://github.com/codeling/bfstop/issues/250, section 3): the commands
# "site" and "prepare" of proxy.sh, which sources this file (it uses
# proxy.sh's functions).

BFSTOP_LANGUAGES="ca-ES de-DE es-ES fr-FR it-IT nl-NL pt-BR pt-PT ru-RU"

# "<version> <PHP of the image>" of a Joomla version as given on the command line
joomla_release() {
	case "$1" in
		4|4.4) echo "4.4.14 8.2" ;;
		5.0) echo "5.0.3 8.2" ;;
		5.3) echo "5.3.4 8.2" ;;
		5|5.4) echo "5.4.12 8.2" ;;
		6.1) echo "6.1.4 8.4" ;;
		6|6.2) echo "6.2.2 8.5" ;;
		# a full version needs its SHA-256 in tests/ci/joomla-checksums.sha256
		[45].[0-9]*.*) echo "$1 8.2" ;;
		6.[0-9]*.*) echo "$1 8.4" ;;
		*) die "Joomla version '$1': 4.4, 5.0, 5.3, 5.4, 6.1, 6.2 or a full version" ;;
	esac
}

# whether BFStop 2 installs on this Joomla version (5.4 or later)
bfstop2_runs_on() { [ "$(printf '5.4.0\n%s\n' "$1" | sort -V | head -n 1)" = "5.4.0" ]; }

# A new site, from nothing: make_site CASE JOOMLA PACKAGE TOPOLOGY [mysql|pgsql]
# PACKAGE: none, previous (1.5.2), checkout or a zip. Uses BFSTOP_SETUP as
# lib/init.sh does.
make_site() {
	local case_id="$1" joomla="$2" what="$3" topology="$4" db="${5:-mysql}"
	local release version php
	release="$(joomla_release "$joomla")"
	read -r version php <<< "$release"
	[ -f "$RIG_DIR/scenarios/$topology.compose.yml" ] || die "no topology '$topology'"
	if [ "$what" = "checkout" ] && ! bfstop2_runs_on "$version"; then
		die "BFStop 2 needs Joomla 5.4 or later: use 'previous' on Joomla $version, then './proxy.sh install checkout' to see it refused"
	fi
	preflight
	cmd_reset
	printf 'JOOMLA_VERSION=%s\nJOOMLA_IMAGE=docker.io/library/joomla:%s-php%s-apache\nRIG_DB=%s\nRIG_PREPARED=%s\n' \
		"$version" "$version" "$php" "$db" "$case_id" > "$DATA_DIR/.site"
	export JOOMLA_VERSION="$version" JOOMLA_IMAGE="docker.io/library/joomla:$version-php$php-apache" \
		RIG_DB="$db" RIG_PREPARED="$case_id"
	BFSTOP_INSTALL="$what" cmd_up "$topology"
	# 1.5.2 installs its plugin disabled: enable it, as on a site which uses it
	if [ "$what" = "previous" ] && [ "$db" = "mysql" ]; then
		apply_settings
	fi
}

# --- pieces of the conditions --------------------------------------------

# BFStop's settings (2.x: the component's params): component_set key value ...
component_set() {
	local pairs=""
	while [ $# -ge 2 ]; do
		pairs="$pairs, '\$.$1', '$2'"
		shift 2
	done
	sql "UPDATE jos_extensions SET params = JSON_SET(params$pairs) WHERE type = 'component' AND element = 'com_bfstop'"
}

# 1.x's settings, the system plugin's params, replaced as a whole
plugin_params() {
	sql "UPDATE jos_extensions SET enabled = 1, params = '$1'
		WHERE type = 'plugin' AND folder = 'system' AND element = 'bfstop'"
}

# Joomla sends its mail to the service "mail" (http://127.0.0.1:8025/)
mail_on() {
	joomla_config mailonline=true mailer=smtp smtphost=mail smtpport=1025 smtpauth=false smtpsecure=none \
		mailfrom=site@bfstop.test fromname=BFStop-rig "live_site=${1:-http://bfstop.test}"
}

# some failed logins and blocks, with public addresses
seed_entries() {
	local address
	for address in 8.8.8.8 1.1.1.1 2a00:1450:4001:800::200e; do
		sql "INSERT INTO jos_bfstop_failedlogin (username, ipaddress, logtime, origin, handled)
			VALUES ('admin', '$address', CURRENT_TIMESTAMP, 0, TRUE)"
		sql "INSERT INTO jos_bfstop_bannedip (ipaddress, crdate, duration) VALUES ('$address', CURRENT_TIMESTAMP, 0)"
	done
}

copy_htaccess() { cp "$DATA_DIR/joomla/htaccess.txt" "$DATA_DIR/joomla/.htaccess"; }

# A local update server which offers the checkout's package as the published
# 2.0.0 (the real one offers no 2.x before the release), made by
# package/update-server.php, and the site's update sites pointed at it.
preview_update_server() {
	local zip sha previous_sha
	zip="$(jexec bash /rig/package.sh checkout)"
	previous_sha="$(awk '!/^#/ && NF { print $1; exit }' "$REPO_DIR/tests/ci/previous-release.sha256")"
	jexec mkdir -p rig-updates
	jexec cp "$zip" rig-updates/pkg_bfstop-2.0.0.zip
	sha="$(jexec sha256sum rig-updates/pkg_bfstop-2.0.0.zip | cut -d' ' -f1)"
	cat > "$DATA_DIR/joomla/rig-updates/releases.json" <<EOF
[{"tag_name": "2.0.0", "html_url": "https://github.com/codeling/bfstop/releases", "assets": [
   {"name": "pkg_bfstop-2.0.0.zip", "browser_download_url": "https://rig.invalid/pkg_bfstop-2.0.0.zip", "digest": "sha256:$sha"}]},
 {"tag_name": "1.5.2", "html_url": "https://github.com/codeling/bfstop/releases/tag/1.5.2", "assets": [
   {"name": "pkg_bfstop-1.5.2.zip", "browser_download_url": "https://github.com/codeling/bfstop/releases/download/1.5.2/pkg_bfstop-1.5.2.zip", "digest": "sha256:$previous_sha"}]}]
EOF
	jexec php /src/package/update-server.php rig-updates/releases.json rig-updates
	sed -i 's|https://rig.invalid|http://joomla1/rig-updates|; s|https://bfstop.de|http://joomla1/rig-updates|' \
		"$DATA_DIR"/joomla/rig-updates/update*.xml
	sql "UPDATE jos_update_sites SET location = 'http://joomla1/rig-updates/update.xml', enabled = 1,
		last_check_timestamp = 0 WHERE location LIKE '%bfstop%'"
	sql "DELETE FROM jos_updates"
}

next_steps() {
	echo
	echo "== Ready: Joomla $JOOMLA_VERSION, BFStop $(v="$(bfstop_version)"; echo "${v:-not installed}")"
	echo "Browser: set $(printf '127.0.0.1:%s' "${BROWSER_PROXY_PORT:-3128}") as its HTTP/HTTPS proxy, then open http://bfstop.test/administrator/"
	echo "Admin: $ADMIN_USERNAME / $ADMIN_PASSWORD   User: $USER_USERNAME / $USER_PASSWORD"
	echo "Now:"
	printf '  - %s\n' "$@"
}

# --- the cases ------------------------------------------------------------

prepare_usage() {
	cat <<'EOF'
usage: proxy.sh prepare <case> [options]     (wipes the current site)

  h1 [unsaved|noblock|htaccess|delays]  1.5.2 with data, to update to 2.0
  h2 [--rows=N] [--time-limit=SEC]      1.5.2 with a large failed-login table (1000000)
  h3 [4.4|5.0|5.3|5.4|6.2] [--live-updates]  1.5.2 and an updater (5.4)
  h4 [caddy-tls|chain|cdn|lb]           1.5.2 behind proxies (caddy-tls)
  h5                                    2.0 with settings and data, for the Plugin Manager
  h6 [--sef=on|off] [--menu=on|off]     2.0, mail, the browser's address blocked
  h7 [unblock|proxy-warning]            2.0 and mail
  h8 [--protect=frontend,backend,api]   2.0 "Login Only", Web Services API, MFA user
  h9 [apache|nginx]                     2.0 blocking with .htaccess or nginx's deny file
  h10 --mmdb=FILE                       2.0 with your GeoLite2 database
  h11                                   2.0 with data, a log and the task, to uninstall
  h12                                   PostgreSQL, Joomla without BFStop
  h13 [checkout|previous]               all languages, then 2.0 (assistant pending) or 1.5.2
  h14 [lazy|cron]                       2.0 with old data and the maintenance task due

h2, h5-h14 take --joomla=VERSION (5.4; h12 and h13: 6.2), as do h1 and h4.
Release step 6.4 (what each Joomla version is offered): h3 with each version.
EOF
}

cmd_prepare() {
	local id="${1:-}"
	[ -n "$id" ] || { prepare_usage; return 0; }
	shift
	local arg variant="" joomla="" rows=1000000 time_limit="" sef=on menu=on protect="frontend,backend,api" mmdb="" live=""
	for arg in "$@"; do
		case "$arg" in
			--joomla=*) joomla="${arg#*=}" ;;
			--rows=*) rows="${arg#*=}" ;;
			--time-limit=*) time_limit="${arg#*=}" ;;
			--sef=on|--sef=off) sef="${arg#*=}" ;;
			--menu=on|--menu=off) menu="${arg#*=}" ;;
			--protect=*) protect="${arg#*=}" ;;
			--mmdb=*) mmdb="${arg#*=}" ;;
			--live-updates) live=1 ;;
			-*) die "unknown option $arg" ;;
			*) variant="$arg" ;;
		esac
	done
	[[ "$rows" =~ ^[0-9]+$ ]] || die "--rows: a number"
	[[ "$time_limit" =~ ^[0-9]*$ ]] || die "--time-limit: seconds"
	# cases which set up a site themselves: BFStop's setup is wanted unless said otherwise
	export BFSTOP_SETUP=1

	case "$id" in
	h1)
		case "${variant:=unsaved}" in unsaved|noblock|htaccess|delays) ;; *) die "h1: unsaved, noblock, htaccess or delays" ;; esac
		make_site h1 "${joomla:-5.4}" previous direct
		jexec env JOOMLA_ROOT=/var/www/html php /src/tests/Upgrade/fixtures/seed.php
		failed_logins b http://bfstop.test 2 > /dev/null || true
		case "$variant" in
			unsaved) plugin_params '{}' ;;
			noblock) plugin_params '{"blockEnabled":"0","useHtaccess":"0","blockNumber":"15"}' ;;
			delays) plugin_params '{"blockEnabled":"1","useHtaccess":"0","blockNumber":"15","delayDuration":"5","adaptiveDelay":"1"}' ;;
			htaccess)
				copy_htaccess
				plugin_params '{"blockEnabled":"1","useHtaccess":"1","blockNumber":"3","blockDuration":"1440"}'
				failed_logins a http://bfstop.test 3 > /dev/null || true
				;;
		esac
		next_steps "./proxy.sh install checkout --web   (the update, as in the browser)" \
			"walk through the setup assistant, then save the settings page"
		;;
	h2)
		make_site h2 "${joomla:-5.4}" previous direct
		echo "== Adding $rows failed logins"
		sql "INSERT INTO jos_bfstop_failedlogin (username, ipaddress, logtime, origin, handled)
			SELECT ELT(1 + seq % 4, 'admin', '$USER_USERNAME', CONCAT('user', seq % 5000), CONCAT('Name', seq % 100000)),
				CONCAT('10.', (seq >> 16) & 255, '.', (seq >> 8) & 255, '.', seq & 255),
				NOW() - INTERVAL (seq % 700) DAY, 0, 1
			FROM seq_1_to_$rows"
		if [ -n "$time_limit" ]; then
			podman exec "$(c joomla1)" sh -c "echo max_execution_time=$time_limit > /usr/local/etc/php/conf.d/zz-rig-time.ini && apachectl graceful"
		fi
		next_steps "./proxy.sh install checkout --web   (time it; after a timeout, run it again)" \
			"setup assistant, optional step 'privacy': hash the old usernames" \
			"${time_limit:+PHP time limit $time_limit s until the next 'up'}${time_limit:-for a timeout: prepare h2 --time-limit=5}"
		;;
	h3)
		make_site h3 "${variant:-${joomla:-5.4}}" previous direct
		if [ -z "$live" ]; then
			preview_update_server
		fi
		next_steps "System -> Update -> Extensions -> Find Updates ($([ -n "$live" ] && echo "the real update server" || echo "a local preview server offering the checkout as 2.0.0")): 2.0.0 only on Joomla 5.4 and later" \
			"./proxy.sh install checkout   (below Joomla 5.4 it must be refused)" \
			"on 5.4: System -> Update -> Joomla, the pre-update check for Joomla 6 (needs the internet)"
		;;
	h4)
		variant="${variant:-caddy-tls}"
		case "$variant" in caddy-tls|chain|cdn|lb) ;; *) die "h4: caddy-tls, chain, cdn or lb" ;; esac
		make_site h4 "${joomla:-5.4}" previous "$variant"
		next_steps "./proxy.sh install checkout --web   (the plugin must be disabled, and say so)" \
			"setup assistant: proxy step and dry run must show your address (172.31.77.103)" \
			"then change the proxy, e.g. ./proxy.sh up cdn (site and settings stay): mismatch check, quick icon" \
			"a real proxy and Cloudflare are only simulated here"
		;;
	h5)
		make_site h5 "${joomla:-5.4}" checkout direct
		component_set blockNumber 7 blockDuration 60 emailaddress admin@bfstop.test logLevel 64
		seed_entries
		next_steps "System -> Plugins -> System - Brute Force Stop: open, save; the settings (blockNumber 7, duration 1 hour) must survive" \
			"disable that plugin: the component's views still load, banner and quick icon say BFStop is not active"
		;;
	h6)
		make_site h6 "${joomla:-5.4}" checkout direct
		apply_settings --no-proxy --block-mode=full
		mail_on
		cmd_sef "$sef"
		cmd_menu "$menu"
		sql "INSERT INTO jos_bfstop_bannedip (ipaddress, crdate, duration) VALUES ('$RIG_NET.103', CURRENT_TIMESTAMP, 0)"
		next_steps "your browser's address is blocked; reset the password of $USER_USERNAME and ask for the username ($USER_EMAIL), mails: http://127.0.0.1:8025/" \
			"the other combinations: ./proxy.sh sef on|off, ./proxy.sh menu on|off" \
			"lift the block: ./proxy.sh unblock $RIG_NET.103"
		;;
	h7)
		case "${variant:=unblock}" in unblock|proxy-warning) ;; *) die "h7: unblock or proxy-warning" ;; esac
		if [ "$variant" = "unblock" ]; then
			make_site h7 "${joomla:-5.4}" checkout direct
			apply_settings --no-proxy --block-mode=full
			mail_on
			component_set notifyBlockedUser 1 emailaddress "$ADMIN_EMAIL"
			# the unblock mail goes to users who logged in from that address before
			podman exec "$(c client-a)" /rig/login.sh http://bfstop.test "$USER_USERNAME" "$USER_PASSWORD" 1 \
				-x http://browser:3128 > /dev/null
			next_steps "./proxy.sh fail browser 3   (blocks your address and mails $USER_USERNAME), mails: http://127.0.0.1:8025/" \
				"open the unblock link: confirmation page, then the button; also from another address: ./proxy.sh client b '<link>'" \
				"test-mail button on the settings page"
		else
			make_site h7 "${joomla:-5.4}" checkout caddy-tls
			apply_settings --no-proxy --block-mode=full
			mail_on https://bfstop.test
			component_set emailaddress "$ADMIN_EMAIL"
			next_steps "./proxy.sh fail a 3   (blocks the unconfigured proxy: the super users get the proxy warning)" \
				"mails: http://127.0.0.1:8025/ ; then ./proxy.sh unblock $RIG_NET.10"
		fi
		;;
	h8)
		local mask=0 origin
		for origin in ${protect//,/ }; do
			case "$origin" in
				frontend) mask=$((mask | 1)) ;;
				backend) mask=$((mask | 2)) ;;
				api) mask=$((mask | 4)) ;;
				*) die "--protect: frontend, backend and/or api" ;;
			esac
		done
		make_site h8 "${joomla:-5.4}" checkout direct
		apply_settings --no-proxy --block-mode=loginonly
		component_set enabledForOrigin "$mask"
		sql "UPDATE jos_extensions SET enabled = 1 WHERE type = 'plugin' AND folder = 'api-authentication' AND element = 'basic'"
		# TOTP with a fixed secret for the frontend user
		sql "INSERT INTO jos_user_mfa (user_id, title, method, \`default\`, options, created_on)
			SELECT id, 'rig', 'totp', 1, '{\"key\":\"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\"}', NOW()
			FROM jos_users WHERE username = '$USER_USERNAME'"
		next_steps "protected: $protect (change with --protect); blocking mode Login Only" \
			"MFA: $USER_USERNAME has TOTP, secret JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP (add it to an authenticator app)" \
			"API: ./proxy.sh client a -sS -u $ADMIN_USERNAME:wrong http://bfstop.test/api/index.php/v1/users" \
			"backend and frontend logins in the browser; ./proxy.sh blocks"
		;;
	h9)
		case "${variant:=apache}" in
		apache)
			make_site h9 "${joomla:-5.4}" checkout direct
			copy_htaccess
			apply_settings --no-proxy --block-mode=htaccess
			component_set blockDuration 5
			next_steps "./proxy.sh fail a 3, then ./proxy.sh client a -sSI http://bfstop.test/README.txt (403 from Apache); client b gets 200" \
				"blocks expire after 5 minutes; ./proxy.sh cli scheduler:run --all removes them from .htaccess" \
				"unblock links need mail: see prepare h7"
			;;
		nginx)
			make_site h9 "${joomla:-5.4}" checkout nginx
			"$RIG_DIR/scenarios/nginx.sh" setup
			component_set blockDuration 5
			next_steps "./proxy.sh fail a 3, then ./proxy.sh client a -sSI http://bfstop.test/README.txt (403 from nginx, within a few seconds); client b gets 200" \
				"the file: $DATA_DIR/joomla/rig-nginx/bfstop-deny.conf" \
				"browse directly to nginx through the browser proxy, as above"
			;;
		*) die "h9: apache or nginx" ;;
		esac
		;;
	h10)
		[ -f "$mmdb" ] || die "h10 needs your GeoLite2 Country or City database: prepare h10 --mmdb=/path/GeoLite2-Country.mmdb"
		# cmd_reset wipes DATA_DIR/joomla; the file may be in there
		mkdir -p "$DATA_DIR/cache"
		cp "$mmdb" "$DATA_DIR/cache/geoip.mmdb"
		make_site h10 "${joomla:-5.4}" checkout direct
		apply_settings --no-proxy --block-mode=full
		mkdir -p "$DATA_DIR/joomla/rig-geoip"
		cp "$DATA_DIR/cache/geoip.mmdb" "$DATA_DIR/joomla/rig-geoip/geoip.mmdb"
		component_set geoDbPath /var/www/html/rig-geoip/geoip.mmdb riskGeoEnabled 1 riskGeoHomeCountries DE
		seed_entries
		next_steps "Brute Force Stop -> Blocks -> 'Information for IP Address' of 8.8.8.8, 1.1.1.1, 2a00:1450:4001:800::200e" \
			"country risk signal on, home country DE: change it on the settings page"
		;;
	h11)
		make_site h11 "${joomla:-5.4}" checkout direct
		apply_settings --no-proxy --block-mode=full
		failed_logins a http://bfstop.test 3 > /dev/null || true
		next_steps "System -> Manage -> Extensions: uninstall the Brute Force Stop package" \
			"then check: no jos_bfstop_* tables, no plg_system_bfstop*.log.php, no 'Brute Force Stop maintenance' task, no bfstop extensions"
		;;
	h12)
		make_site h12 "${joomla:-6.2}" none direct pgsql
		next_steps "./proxy.sh install checkout --web   (or upload the package in the browser)" \
			"setup assistant and every view of the component" \
			"database: ./proxy.sh blocks"
		;;
	h13)
		case "${variant:=checkout}" in checkout|previous) ;; *) die "h13: checkout or previous" ;; esac
		local version
		read -r version _ <<< "$(joomla_release "${joomla:-6.2}")"
		bfstop2_runs_on "$version" || [ "$variant" = "previous" ] || die "h13: checkout needs Joomla 5.4 or later"
		make_site h13 "${joomla:-6.2}" none direct
		# shellcheck disable=SC2086
		jexec bash /rig/languages.sh $BFSTOP_LANGUAGES || echo "proxy.sh: warning: not all language packs could be installed" >&2
		cmd_install "$variant"
		if [ "$variant" = "previous" ]; then
			apply_settings
		fi
		next_steps "./proxy.sh language de-DE (or: $BFSTOP_LANGUAGES), then log in to the backend" \
			"$([ "$variant" = checkout ] && echo "Components -> Brute Force Stop -> Setup Assistant" || echo "./proxy.sh install checkout --web, then the setup assistant (the texts of an update)")"
		;;
	h14)
		case "${variant:=lazy}" in lazy|cron) ;; *) die "h14: lazy or cron" ;; esac
		make_site h14 "${joomla:-5.4}" checkout direct
		apply_settings --no-proxy --block-mode=full
		sql "INSERT INTO jos_bfstop_failedlogin (username, ipaddress, logtime, origin, handled)
			VALUES ('old', '8.8.8.8', NOW() - INTERVAL 60 DAY, 0, 1)"
		sql "INSERT INTO jos_bfstop_bannedip (ipaddress, crdate, duration) VALUES ('8.8.8.8', NOW() - INTERVAL 60 DAY, 5)"
		sql "UPDATE jos_scheduler_tasks SET next_execution = '2000-01-01 00:00:00' WHERE type = 'bfstop.maintenance'"
		if [ "$variant" = "cron" ]; then
			sql "UPDATE jos_extensions SET params = JSON_SET(IF(params = '', '{}', params), '\$.lazy_scheduler', JSON_OBJECT('enabled', 0))
				WHERE type = 'component' AND element = 'com_scheduler'"
		fi
		next_steps "$([ "$variant" = lazy ] && echo "open pages of the site: the lazy scheduler runs the task" || echo "lazy scheduler off; as cron would: ./proxy.sh cli scheduler:run --all")" \
			"./proxy.sh blocks   (the 60 days old failed login of 8.8.8.8 must be gone)" \
			"./proxy.sh cli bfstop:status / bfstop:setup / bfstop:unblock <address>"
		;;
	*)
		prepare_usage >&2
		exit 2
		;;
	esac
}

# a fresh site without a checklist case: site JOOMLA [PACKAGE] [options]
cmd_site() {
	local joomla="" what=none topology=direct db=mysql arg
	export BFSTOP_SETUP=1
	for arg in "$@"; do
		case "$arg" in
			--topology=*) topology="${arg#*=}" ;;
			--db=mysql|--db=pgsql) db="${arg#*=}" ;;
			--no-setup) export BFSTOP_SETUP=0 ;;
			-*) die "unknown option $arg" ;;
			none|previous|checkout|*.zip) what="$arg" ;;
			*) [ -z "$joomla" ] || die "unknown argument $arg"; joomla="$arg" ;;
		esac
	done
	[ -n "$joomla" ] || die "usage: proxy.sh site <joomla version> [none|previous|checkout|<zip>] [--topology=direct] [--db=pgsql] [--no-setup]"
	make_site site "$joomla" "$what" "$topology" "$db"
	# as users have it: 1.5.2 installs its plugin disabled
	if [ "$db" = "mysql" ] && [ "$what" != "previous" ]; then
		apply_settings --no-proxy --block-mode=full
	fi
	next_steps "test away; ./proxy.sh install <previous|checkout|zip> [--web] changes BFStop"
}

# --- switches of a running site -------------------------------------------

cmd_sef() {
	case "${1:-}" in
		on) joomla_config sef=true sef_rewrite=false ;;
		off) joomla_config sef=false sef_rewrite=false ;;
		*) die "usage: proxy.sh sef on|off" ;;
	esac
}

cmd_menu() {
	case "${1:-}" in on|off) ;; *) die "usage: proxy.sh menu on|off" ;; esac
	stage
	jexec php /rig/menu.php "$1"
}

cmd_language() {
	local tag="${1:?usage: proxy.sh language <tag, e.g. de-DE>}"
	[[ "$tag" =~ ^[a-z]{2,3}-[A-Z]{2}$ ]] || die "not a language tag: $tag"
	[ -d "$DATA_DIR/joomla/administrator/language/$tag" ] || die "language $tag is not installed (prepare h13 installs BFStop's)"
	sql "UPDATE jos_users SET params = JSON_SET(IF(params = '', '{}', params), '\$.admin_language', '$tag', '\$.language', '$tag')
		WHERE username = '$ADMIN_USERNAME'"
	echo "The language of $ADMIN_USERNAME is $tag (log in again)"
}
