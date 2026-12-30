<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Integration;

/**
 * The links to pages of the site go to the site, whichever application the
 * failed login went to: the unblock page (in the mail about a block) and
 * the password reset (recommended to the client, see Responder). Joomla
 * derives its addresses (Uri::base(), Uri::root()) from the script name of
 * the request only outside the CLI - PHP's built-in web server counts as
 * CLI too - so this runs a script in each application's directory through
 * php-cgi, as a web server would.
 */
class UnblockLinkTest extends IntegrationTestCase
{
	private const Expected = 'http://www.example.org/index.php?option=com_bfstop&view=tokenunblock&token=T0KEN';

	/**
	 * The link $code (a PHP expression) gives in the application of
	 * $directory, requested from $host; $require: the file of its class.
	 */
	private function linkBuiltIn($cgi, $directory, $host = 'www.example.org', $liveSite = '',
		$require = BFSTOP_LIBRARY_ROOT.'/src/Helper/TokenHelper.php',
		$code = '\\Codeling\\Library\\Bfstop\\Helper\\TokenHelper::unblockLink("T0KEN")')
	{
		$root = realpath(getenv('JOOMLA_ROOT'));
		$probe = $root.$directory.'/bfstop-unblock-link-test.php';
		$apps = array('' => 'SiteApplication', '/administrator' => 'AdministratorApplication', '/api' => 'ApiApplication');
		file_put_contents($probe, '<?php
define("_JEXEC", 1);
define("JPATH_BASE", __DIR__);
require JPATH_BASE."/includes/defines.php";
require JPATH_BASE."/includes/framework.php";
require '.var_export($require, true).';
$c = \\Joomla\\CMS\\Factory::getContainer();
$c->get("config")->set("live_site", '.var_export($liveSite, true).');
foreach (array("session.web.site", "session.web.administrator", \\Joomla\\Session\\SessionInterface::class) as $alias)
{
	$c->alias($alias, "session.cli");
}
\\Joomla\\CMS\\Factory::$application = $c->get(\\Joomla\\CMS\\Application\\'.$apps[$directory].'::class);
// as Joomla does before it routes: the routers boot the components
\\Joomla\\CMS\\Factory::$application->createExtensionNamespaceMap();
echo "\nLINK: ", '.$code.', "\n";
');
		try
		{
			$env = array('REDIRECT_STATUS' => '1', 'GATEWAY_INTERFACE' => 'CGI/1.1', 'REQUEST_METHOD' => 'GET',
				'SCRIPT_FILENAME' => $probe, 'SCRIPT_NAME' => $directory.'/bfstop-unblock-link-test.php',
				'REQUEST_URI' => $directory.'/bfstop-unblock-link-test.php', 'HTTP_HOST' => $host,
				'SERVER_NAME' => $host, 'SERVER_PORT' => '80', 'REMOTE_ADDR' => '192.0.2.1');
			$process = proc_open(array($cgi, '-d', 'display_errors=1', $probe), array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env);
			$output = stream_get_contents($pipes[1]).stream_get_contents($pipes[2]);
			proc_close($process);
			$this->assertSame(1, preg_match('/^LINK: (.*)$/m', $output, $m), $output);
			return trim($m[1]);
		}
		finally
		{
			@unlink($probe);
		}
	}

	public function testUnblockLinkGoesToTheSiteFromEveryApplication()
	{
		$cgi = trim((string) shell_exec('command -v php-cgi 2>/dev/null'));
		if ($cgi === '')
		{
			$this->markTestSkipped('php-cgi is not installed');
		}
		// a block caused by failed logins through the API mailed a link into
		// api/, where there is no unblock page
		foreach (array('' => 'site', '/administrator' => 'backend', '/api' => 'API') as $directory => $name)
		{
			$this->assertSame(self::Expected, $this->linkBuiltIn($cgi, $directory), $name);
		}
	}

	public function testUnblockLinkHasTheLiveSiteNotTheRequestedHost()
	{
		$cgi = trim((string) shell_exec('command -v php-cgi 2>/dev/null'));
		if ($cgi === '')
		{
			$this->markTestSkipped('php-cgi is not installed');
		}
		// the request which gets an address blocked is the attacker's, and so
		// is the host it names; without $live_site the link has that host
		$this->assertSame('http://attacker.example/index.php?option=com_bfstop&view=tokenunblock&token=T0KEN',
			$this->linkBuiltIn($cgi, '', 'attacker.example'));
		foreach (array('' => 'site', '/administrator' => 'backend', '/api' => 'API') as $directory => $name)
		{
			$this->assertSame(self::Expected, $this->linkBuiltIn($cgi, $directory, 'attacker.example', 'http://www.example.org'), $name);
		}
	}

	public function testPasswordResetLinkGoesToTheSiteFromTheBackend()
	{
		$cgi = trim((string) shell_exec('command -v php-cgi 2>/dev/null'));
		if ($cgi === '')
		{
			$this->markTestSkipped('php-cgi is not installed');
		}
		$link = fn ($directory) => $this->linkBuiltIn($cgi, $directory, 'www.example.org', '',
			BFSTOP_PLUGIN_ROOT.'/src/Service/Responder.php',
			'\\Codeling\\Plugin\\System\\Bfstop\\Service\\Responder::passwordResetLink()');
		$site = $link('');
		$this->assertMatchesRegularExpression('#^/index\.php.*reset#', $site);
		// the backend's router gave administrator/index.php?option=com_users&...,
		// where a guest only gets the login form; the API shows no messages
		$this->assertSame($site, $link('/administrator'), 'backend');
	}
}
