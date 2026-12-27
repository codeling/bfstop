#!/bin/sh
# nginx reads an included file only when it is (re)loaded: reload when BFStop's
# deny file changes.
( last=""
while sleep 2; do
	now="$(cat /var/www/html/rig-nginx/*.conf 2> /dev/null | md5sum)"
	[ -n "$last" ] && [ "$now" != "$last" ] && nginx -s reload
	last="$now"
done ) &
exec nginx -g 'daemon off;'
