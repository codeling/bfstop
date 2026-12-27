#!/usr/bin/env bash
#
# Topology direct: client -> joomla1, no proxy. It has no checks of its own.
#
#   scenarios/direct.sh setup   (needs ./proxy.sh up direct)
set -euo pipefail
# shellcheck source=../lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
load_env_files

case "${1:-setup}" in
	setup)
		reset_bfstop_state
		joomla_config behind_loadbalancer=false force_ssl=0
		apply_settings --no-proxy --block-mode=full
		;;
	test) echo "-- direct: no checks" ;;
	*) echo "usage: $0 [setup|test]" >&2; exit 2 ;;
esac
