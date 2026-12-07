#!/bin/bash
# Runs INSIDE a client container (mounted at /rig): failed logins on the
# Joomla frontend, the way a browser sends them - open the login form (for
# the session cookie and the form token), then post wrong passwords.
#
#   /rig/login.sh BASE_URL USERNAME PASSWORD COUNT [curl options...]
#
# Prints one line per request: "form|attempt<i> <status> <node> <location>"
# (node: the X-Node header of the Joomla node that answered).
set -uo pipefail
base="$1" user="$2" pass="$3" count="$4"
shift 4
jar="$(mktemp)"
trap 'rm -f "$jar" "$jar.html"' EXIT
fmt='%{http_code} %header{x-node} %header{location}'

# -L: Joomla redirects to the SEF URL of the form
line="$(curl -sS -L -c "$jar" -b "$jar" -o "$jar.html" -w "$fmt" "$@" "$base/index.php?option=com_users&view=login")"
echo "form $line"
token="$(grep -oE 'name="[a-f0-9]{32}" value="1"' "$jar.html" | head -n 1 | cut -d'"' -f2)"
if [ -z "$token" ]; then
	echo "form-without-token"
	exit 1
fi
for i in $(seq "$count"); do
	line="$(curl -sS -c "$jar" -b "$jar" -o /dev/null -w "$fmt" "$@" \
		--data-urlencode "username=$user" --data-urlencode "password=$pass" --data "$token=1" \
		"$base/index.php?option=com_users&task=user.login")"
	echo "attempt$i $line"
done
