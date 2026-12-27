#!/usr/bin/env bash
#
# Runs INSIDE joomla1 (proxy.sh init), as your UID: installs Joomla and, as
# BFSTOP_INSTALL says, BFStop, the way tests/ci/install-joomla.sh does -
# reusing its parts (download-joomla.sh, which checks the SHA-256 against
# tests/ci/joomla-checksums.sha256; package/build.sh and fetch-verified.sh
# through package.sh) - but with the users of .env instead of the fixed CI
# admin. /src is a copy of the checkout (proxy.sh stage), /var/www/html the
# Joomla root (DATA_DIR/joomla), /packages DATA_DIR/packages.
#
#   BFSTOP_INSTALL  checkout (default): the package built from the checkout
#                   previous: the release of tests/ci/previous-release.sha256
#                   none: Joomla only
#                   /packages/<zip>: that package
#   BFSTOP_SETUP    1 (default): complete BFStop's setup with
#                   "bfstop:setup --no-proxy" (2.x) or enable the plugin
#                   (1.x, which installs it disabled); 0: leave it as the
#                   installation left it (a first install as users get it)
set -euo pipefail

: "${JOOMLA_VERSION:?}" "${DB_ROOT_PASSWORD:?}" "${DB_NAME:?}"
: "${ADMIN_USERNAME:?}" "${ADMIN_PASSWORD:?}" "${ADMIN_EMAIL:?}"
: "${USER_USERNAME:?}" "${USER_PASSWORD:?}" "${USER_EMAIL:?}"
install="${BFSTOP_INSTALL:-checkout}"
site=/var/www/html
export DOWNLOAD_CACHE=/cache HOME=/tmp
cd "$site"

if [ ! -f index.php ]; then
	/src/tests/ci/download-joomla.sh "$JOOMLA_VERSION" "$site"
fi

if [ ! -f configuration.php ]; then
	db=(--db-type=mysqli --db-host=db --db-user=root)
	if [ "${RIG_DB:-mysql}" = "pgsql" ]; then
		db=(--db-type=pgsql --db-host=postgres --db-user=postgres)
	fi
	# Joomla 4 has no public folder
	public=(--public-folder="")
	case "$JOOMLA_VERSION" in 4.*) public=() ;; esac
	echo "Installing Joomla $JOOMLA_VERSION (${db[*]})"
	php installation/joomla.php install -n \
		--site-name="BFStop proxy rig" \
		--admin-user="Rig Admin" --admin-username="$ADMIN_USERNAME" \
		--admin-password="$ADMIN_PASSWORD" --admin-email="$ADMIN_EMAIL" \
		"${db[@]}" --db-pass="$DB_ROOT_PASSWORD" --db-name="$DB_NAME" --db-prefix=jos_ \
		--db-encryption=0 "${public[@]}"
fi

if ! php cli/joomla.php user:list 2>/dev/null | grep -q " $USER_USERNAME "; then
	echo "Adding the user $USER_USERNAME"
	php cli/joomla.php user:add -n --username="$USER_USERNAME" --name="Rig User" \
		--password="$USER_PASSWORD" --email="$USER_EMAIL" --usergroup=Registered
fi

# no mail server in the rig
php cli/joomla.php config:set mailonline=false -n > /dev/null

if [ "$install" = "none" ]; then
	echo "BFSTOP_INSTALL=none: Joomla without BFStop"
	exit 0
fi

package="$(bash /rig/package.sh "$install")"
echo "Installing $(basename "$package")"
php cli/joomla.php extension:install --path="$package" -n

if [ "${BFSTOP_SETUP:-1}" = "0" ]; then
	echo "BFSTOP_SETUP=0: BFStop's setup left as the installation left it"
	php cli/joomla.php bfstop:status 2>/dev/null || true
elif php cli/joomla.php list 2>/dev/null | grep -q 'bfstop:setup'; then
	# activates the plugin (it installs disabled); every scenario applies its
	# own proxy settings afterwards
	php cli/joomla.php bfstop:setup --no-proxy -n
else
	echo "BFStop without bfstop:setup (1.x): the scenario's setup enables the plugin"
fi
