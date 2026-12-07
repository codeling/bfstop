<?php
/*
 * DEV ONLY - part of the proxy test rig (tests/proxy), never of the package.
 * Prints what this node sees of a request: the TCP peer and every header a
 * proxy may have added, so that you can see what each hop passes on.
 * Plain text, one "key: value" per line.
 */
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
$out = array(
	'node' => getenv('NODE_NAME') ?: gethostname(),
	'REMOTE_ADDR' => $_SERVER['REMOTE_ADDR'] ?? '',
	'REMOTE_PORT' => $_SERVER['REMOTE_PORT'] ?? '',
	'HTTPS' => $_SERVER['HTTPS'] ?? '',
	'SERVER_PORT' => $_SERVER['SERVER_PORT'] ?? '',
	'REQUEST_SCHEME' => $_SERVER['REQUEST_SCHEME'] ?? '',
	'HTTP_HOST' => $_SERVER['HTTP_HOST'] ?? '',
);
$headers = array('HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_HOST', 'HTTP_X_FORWARDED_PORT',
	'HTTP_FORWARDED', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_CLIENT_IP',
	'HTTP_CF_CONNECTING_IP', 'HTTP_CF_RAY', 'HTTP_CF_VISITOR', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_VIA');
foreach ($headers as $key)
{
	if (isset($_SERVER[$key]))
	{
		$out[$key] = $_SERVER[$key];
	}
}
// what mod_remoteip changed, where it is on
foreach (array('REMOTE_ADDR_ORIG', 'REMOTEIP_PROXY_PROTOCOL') as $key)
{
	if (isset($_SERVER[$key]))
	{
		$out[$key] = $_SERVER[$key];
	}
}
foreach ($out as $key => $value)
{
	echo $key, ': ', $value, "\n";
}
