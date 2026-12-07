<?php
/*
 * DEV ONLY - part of the proxy test rig (tests/proxy), never of the package.
 * What BFStop's own code makes of this request, with the settings stored in
 * the database: the scenario of the setup assistant (ProxyDetector::detect),
 * its proposal, the dry run of the stored proxy settings (preview), and the
 * hint about Joomla's "Behind Load Balancer". It loads the library installed
 * in this site (libraries/bfstop/src) - the classes it calls need nothing of
 * Joomla - and reads the settings with mysqli, without booting Joomla.
 * Plain text, one "key: value" per line.
 *
 * ?trusted=<proxies>&header=<$_SERVER key>: also the dry run of those
 * settings, not saved (what the setup assistant's proxy step checks before
 * it saves them), e.g. rig-detect.php?trusted=172.31.77.10&header=HTTP_X_FORWARDED_FOR
 */
define('_JEXEC', 1);
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

require_once __DIR__ . '/configuration.php';
require_once __DIR__ . '/libraries/bfstop/src/Helper/IpHelper.php';
require_once __DIR__ . '/libraries/bfstop/src/Service/Setup/ProxyDetector.php';

use Codeling\Library\Bfstop\Helper\IpHelper;
use Codeling\Library\Bfstop\Service\Setup\ProxyDetector;

$config = new JConfig();
$db = new mysqli($config->host, $config->user, $config->password, $config->db);
$row = $db->query("SELECT params FROM {$config->dbprefix}extensions WHERE type = 'component' AND element = 'com_bfstop'")->fetch_row();
$params = json_decode($row[0] ?? '{}', true) ?: array();
$useProxy = (bool) ($params['useProxy'] ?? 0);
$header = (string) (($params['proxyHeaderSource'] ?? '') !== '' ? $params['proxyHeaderSource'] : 'HTTP_X_FORWARDED_FOR');
$trusted = (string) ($params['proxyIpAddress'] ?? '');
$behindLoadBalancer = !empty($config->behind_loadbalancer);

$detected = ProxyDetector::detect($_SERVER,
	array('useProxy' => $useProxy, 'header' => $header, 'trusted' => IpHelper::parseTrustedProxies($trusted)),
	$behindLoadBalancer);
$proposal = ProxyDetector::proposal($detected);
$preview = ProxyDetector::preview($_SERVER, $useProxy, $header, $trusted);

$out = array(
	'node' => getenv('NODE_NAME') ?: gethostname(),
	'REMOTE_ADDR' => $_SERVER['REMOTE_ADDR'] ?? '',
	'settings' => 'useProxy=' . (int) $useProxy . ' header=' . $header . ' trusted="' . $trusted . '"'
		. ' behind_loadbalancer=' . (int) $behindLoadBalancer,
	'scenario' => $detected['scenario'],
	'detected.header' => (string) $detected['header'],
	'detected.last' => (string) $detected['last'],
	'detected.supported' => implode(', ', array_map(array(IpHelper::class, 'headerName'), array_keys($detected['supported']))),
	'detected.unsupported' => implode(', ', $detected['unsupported']),
	'detected.fromTrusted' => $detected['fromTrusted'] ? 'yes' : 'no',
	'proposal' => http_build_query($proposal, '', ' '),
	'needsProxySettings' => ProxyDetector::needsProxySettings($detected['scenario']) ? 'yes' : 'no',
	'preview.address' => $preview['address'],
	'preview.problem' => (string) $preview['problem'],
	'loadBalancerHint' => (string) ProxyDetector::loadBalancerHint($useProxy, $detected['scenario'], $behindLoadBalancer),
);
if (isset($_GET['trusted']))
{
	$tryHeader = (string) ($_GET['header'] ?? 'HTTP_X_FORWARDED_FOR');
	$try = ProxyDetector::preview($_SERVER, true, $tryHeader, (string) $_GET['trusted']);
	$out['dryrun.settings'] = 'header=' . $tryHeader . ' trusted="' . (string) $_GET['trusted'] . '"';
	$out['dryrun.address'] = $try['address'];
	$out['dryrun.problem'] = (string) $try['problem'];
}
foreach ($out as $key => $value)
{
	echo $key, ': ', $value, "\n";
}
