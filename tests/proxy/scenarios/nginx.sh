#!/usr/bin/env bash
#
# Topology nginx: client -> nginx -> joomla1, with nginx including BFStop's
# deny file. It has no checks of its own.
#
#   scenarios/nginx.sh setup   (needs ./proxy.sh up nginx)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

case "${1:-setup}" in
	setup)
		reset_bfstop_state
		joomla_config behind_loadbalancer=true force_ssl=0
		# BFStop writes the file only into a directory which exists
		mkdir -p "$DATA_DIR/joomla/rig-nginx"
		apply_settings --trusted="$RIG_NET.14" --header=X-Forwarded-For --block-mode=full
		sql "UPDATE jos_extensions SET params = JSON_SET(params, '\$.nginxDenyFile', '/var/www/html/rig-nginx/bfstop-deny.conf')
			WHERE type = 'component' AND element = 'com_bfstop'"
		;;
	test) echo "-- nginx: no checks" ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
