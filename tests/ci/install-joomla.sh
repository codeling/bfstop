#!/usr/bin/env bash
#
# Sets up a Joomla site with bfstop installed, for the integration tests:
# downloads the Joomla full package (unless $JOOMLA_ROOT already contains a
# not yet installed Joomla), runs Joomla's CLI installer against the given
# database, and installs bfstop through Joomla's extension installer - the
# way users install it:
#
#   - $BFSTOP_PACKAGE set: that package zip (e.g. the one CI built, or the
#     previous release for the upgrade test)
#   - else: the package built from this checkout by package/build.sh
#
# and completes its setup with the console command "bfstop:setup --no-proxy",
# which activates the system plugin (it installs disabled, until its setup
# assistant has run) - unless BFSTOP_SETUP is 0 (a release before 2.0.0,
# which has no such command, see upgrade-test.sh).
#
# Environment:
#   JOOMLA_VERSION   Joomla version to download, e.g. 5.4.12
#   JOOMLA_ROOT      directory to set up the site in
#   DB_TYPE          mysqli or pgsql
#   DB_HOST, DB_USER, DB_PASS, DB_NAME   database connection (database must exist)
#   BFSTOP_PACKAGE   optional: package zip to install instead of building one
#   BFSTOP_SETUP     optional: 0 to leave the setup of bfstop to the caller
#   SMTP_HOST, SMTP_PORT   optional: an SMTP server without authentication to
#                    send the site's mails to (port 1025 unless given), for
#                    MailHttpTest (Mailpit)
#   DOWNLOAD_CACHE   optional: directory to keep the Joomla package in between
#                    runs, see download-joomla.sh
set -euo pipefail

: "${JOOMLA_ROOT:?}" "${DB_TYPE:?}" "${DB_HOST:?}" "${DB_USER:?}" "${DB_NAME:?}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build_dir="$(mktemp -d)"

if [ ! -f "$JOOMLA_ROOT/index.php" ]; then
	: "${JOOMLA_VERSION:?}"
	# verifies the package against tests/ci/joomla-checksums.sha256
	"$root/tests/ci/download-joomla.sh" "$JOOMLA_VERSION" "$JOOMLA_ROOT"
fi

echo "Installing Joomla ($DB_TYPE on $DB_HOST)"
# the admin username deliberately differs from "admin" only in case, see
# ComponentTest::testWarnsAboutAdminUserCaseInsensitively
php "$JOOMLA_ROOT/installation/joomla.php" install -n \
	--site-name="bfstop tests" \
	--admin-user="Test Admin" --admin-username=Admin \
	--admin-password=bfstop-test-password --admin-email=admin@example.org \
	--db-type="$DB_TYPE" --db-host="$DB_HOST" --db-user="$DB_USER" \
	--db-pass="${DB_PASS:-}" --db-name="$DB_NAME" --db-prefix=jos_ \
	--db-encryption=0 --public-folder=""

if [ -n "${SMTP_HOST:-}" ]; then
	echo "Sending mails to $SMTP_HOST:${SMTP_PORT:-1025}"
	php "$JOOMLA_ROOT/cli/joomla.php" config:set mailer=smtp "smtphost=$SMTP_HOST" \
		"smtpport=${SMTP_PORT:-1025}" smtpauth=false smtpsecure=none -n
fi

install_zip() {
	echo "Installing $(basename "$1")"
	php "$JOOMLA_ROOT/cli/joomla.php" extension:install --path="$1" -n
}

if [ -n "${BFSTOP_PACKAGE:-}" ]; then
	install_zip "$BFSTOP_PACKAGE"
else
	"$root/package/build.sh" "$build_dir" > /dev/null
	install_zip "$build_dir"/pkg_bfstop-*.zip
fi
rm -rf "$build_dir"

if [ "${BFSTOP_SETUP:-1}" != "0" ]; then
	# the sites of the tests are reached directly: no proxy to configure
	echo "Completing the setup of bfstop"
	php "$JOOMLA_ROOT/cli/joomla.php" bfstop:setup --no-proxy -n
fi
