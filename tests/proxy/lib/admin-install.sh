#!/bin/bash
# Runs INSIDE a client container (mounted at /rig): installs (or updates) an
# extension package the way an administrator does in the browser - log in to
# the backend, upload the zip on System - Install - Extensions - through
# whatever proxy BASE_URL goes through. That is the request BFStop's
# installer script looks at (an update through a proxy disables the plugin
# until the setup assistant has run).
#
#   /rig/admin-install.sh BASE_URL USERNAME PASSWORD /packages/<zip> [curl options...]
#
# Prints the messages Joomla showed after the upload.
set -uo pipefail
base="$1" user="$2" pass="$3" package="$4"
shift 4
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
jar="$work/cookies"
admin="$base/administrator/index.php"

token_of() { grep -oE 'name="[a-f0-9]{32}" value="1"' "$1" | head -n 1 | cut -d'"' -f2; }
messages_of() {
	# the system messages of a backend page (#system-message-container, up to
	# the page's form), as text
	tr '\n' ' ' < "$1" | awk '{
		i = index($0, "id=\"system-message-container\""); if (!i) exit
		s = substr($0, i); s = substr(s, index(s, ">") + 1)
		j = index(s, "<form"); if (j) s = substr(s, 1, j - 1)
		gsub(/<[^>]+>/, " ", s); gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); print s
	}'
}

code="$(curl -sS -L -c "$jar" -b "$jar" -o "$work/login.html" -w '%{http_code}' "$@" "$admin")"
token="$(token_of "$work/login.html")"
if [ -z "$token" ]; then
	echo "admin-install: no login form at $admin (HTTP $code)" >&2
	[ "$code" = "403" ] && echo "admin-install: this client (or the proxy it comes through) is blocked" >&2
	exit 1
fi
curl -sS -L -c "$jar" -b "$jar" -o "$work/after-login.html" "$@" \
	--data-urlencode "username=$user" --data-urlencode "passwd=$pass" \
	--data "option=com_login&task=login&$token=1" "$admin"
if grep -q 'name="passwd"' "$work/after-login.html"; then
	echo "admin-install: the login as $user failed:" >&2
	messages_of "$work/after-login.html" >&2
	exit 1
fi
echo "Logged in to the backend as $user"

curl -sS -L -c "$jar" -b "$jar" -o "$work/installer.html" "$@" "$admin?option=com_installer&view=install"
token="$(token_of "$work/installer.html")"
[ -n "$token" ] || { echo "admin-install: no installer form" >&2; exit 1; }
curl -sS -L -c "$jar" -b "$jar" -o "$work/result.html" -w 'upload: HTTP %{http_code}\n' "$@" \
	-F "install_package=@$package" -F "installtype=upload" -F "option=com_installer" \
	-F "task=install.install" -F "$token=1" "$admin?option=com_installer&view=install"
echo "Joomla's messages after the upload:"
messages_of "$work/result.html" | sed 's/^/  /'
