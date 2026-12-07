#!/usr/bin/env bash
#
# Runs INSIDE joomla1 (proxy.sh init / install), as your UID: puts a BFStop
# package into /packages (DATA_DIR/packages) and prints its path there.
#
#   package.sh checkout     built from the checkout (the staged copy in /src)
#                           with package/build.sh
#   package.sh previous     the release in tests/ci/previous-release.sha256
#                           (1.5.2), downloaded and checked against its
#                           SHA-256 with tests/ci/fetch-verified.sh
#   package.sh /packages/x.zip   a zip proxy.sh copied there
set -euo pipefail

what="${1:?usage: package.sh checkout|previous|/packages/<zip>}"
export DOWNLOAD_CACHE=/cache HOME=/tmp
mkdir -p /packages

case "$what" in
	checkout)
		build="$(mktemp -d)"
		trap 'rm -rf "$build"' EXIT
		/src/package/build.sh "$build" > /dev/null
		zip="$(ls "$build"/pkg_bfstop-*.zip)"
		cp "$zip" /packages/
		echo "/packages/$(basename "$zip")"
		;;
	previous)
		read -r expected file < <(grep -v '^#' /src/tests/ci/previous-release.sha256 | grep . | head -n 1)
		version="${file#pkg_bfstop-}"
		version="${version%.zip}"
		/src/tests/ci/fetch-verified.sh "https://github.com/codeling/bfstop/releases/download/$version/$file" \
			"$expected" "/packages/$file" >&2
		echo "/packages/$file"
		;;
	/packages/*.zip)
		[ -f "$what" ] || { echo "no such package: $what" >&2; exit 1; }
		echo "$what"
		;;
	*)
		echo "package.sh: checkout, previous or /packages/<zip>, not '$what'" >&2
		exit 2
		;;
esac
