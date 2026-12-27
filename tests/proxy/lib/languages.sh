#!/usr/bin/env bash
# Runs INSIDE joomla1: installs Joomla's language packs, from Joomla's
# translation list (needs the internet). BFStop's translations are only
# installed for the languages the site has, so this comes before BFStop.
#
#   languages.sh TAG...      e.g. languages.sh de-DE fr-FR
set -euo pipefail
export HOME=/tmp
cd /var/www/html
major="$(php -r 'define("_JEXEC", 1); require "libraries/src/Version.php"; echo Joomla\CMS\Version::MAJOR_VERSION;')"
list="$(curl -fsSL "https://update.joomla.org/language/translationlist_$major.xml")"
failed=""
for tag in "$@"; do
	details="$(echo "$list" | grep -F "element=\"pkg_$tag\"" | grep -oE 'detailsurl="[^"]*"' | head -n 1 | cut -d'"' -f2 || true)"
	url=""
	if [ -n "$details" ]; then
		# the newest version is the first one listed
		url="$(curl -fsSL "$details" | grep -oE '<downloadurl[^>]*>[^<]*' | sed 's/.*>//; s/&amp;/\&/g' | head -n 1 || true)"
	fi
	if [ -n "$url" ] && php cli/joomla.php extension:install --url="$url" -n > /dev/null; then
		echo "language $tag installed"
	else
		failed="$failed $tag"
	fi
done
[ -z "$failed" ] || { echo "languages.sh: no language pack for:$failed" >&2; exit 1; }
