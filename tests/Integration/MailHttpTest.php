<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Integration;

use Codeling\Library\Bfstop\Repository\UnblockTokenRepository;

/**
 * The mails as they leave the site: a burst of failed logins with a forged
 * Host header, the mails read back from Mailpit (https://mailpit.axllent.org),
 * to which the site sends them by SMTP.
 *
 * MAILPIT_URL is the address of its API, e.g. http://127.0.0.1:8025; the
 * site has to be installed with SMTP_HOST and SMTP_PORT set to where it
 * listens, see tests/ci/install-joomla.sh. Skipped without MAILPIT_URL.
 */
class MailHttpTest extends HttpLoginTestCase
{
	private const ForgedHost = 'forged-host.example.net';
	private const LiveSite = 'https://www.example.org';
	private const Administrators = 'security@example.org';
	/** the email address of the account the logins are tried with */
	private const User = 'admin@example.org';

	private $configuration;
	private $permissions;

	public static function setUpBeforeClass(): void
	{
		if (!getenv('MAILPIT_URL'))
		{
			self::markTestSkipped('MAILPIT_URL not set - needs Mailpit, see tests/README.md');
		}
		parent::setUpBeforeClass();
	}

	protected function setUp(): void
	{
		parent::setUp();
		$this->mailpit('messages', 'DELETE');
	}

	protected function tearDown(): void
	{
		if ($this->configuration !== null)
		{
			file_put_contents($this->configurationFile(), $this->configuration);
			chmod($this->configurationFile(), $this->permissions);
			$this->configuration = null;
		}
		parent::tearDown();
	}

	protected function settings(): array
	{
		// every notification there is, without a daily limit which would hide
		// a mail sent twice; unblock links for logins from any address
		return array(
			'emailaddress' => self::Administrators,
			'notifyFailedNumber' => -1,
			'notifyBlockedNumber' => -1,
			'notifyBlockedUser' => 2,
		) + parent::settings();
	}

	public function testMailsDontCarryTheHostTheRequestNamed()
	{
		$responses = $this->wrongLoginsAtOnce(array('Host: '.self::ForgedHost));

		$this->assertSame(array(303 => self::Allowed, 403 => self::Logins - self::Allowed),
			$this->statusCounts($responses));
		// the site does take the forged host for its address: the redirects
		// back to the login form go there
		$redirects = array_filter(array_column($responses, 'location'));
		$this->assertNotEmpty($redirects);
		foreach ($redirects as $location)
		{
			$this->assertSame(self::ForgedHost, parse_url($location, PHP_URL_HOST));
		}

		$mails = $this->mails();
		$this->assertMailsToAdministrators($mails);
		// without $live_site there is no unblock link for the user
		$this->assertSame(array(), $this->mailsTo(self::User, $mails));
		$this->assertNoMailNames(self::ForgedHost, $mails);
		foreach ($mails as $mail)
		{
			$this->assertStringNotContainsString('view=tokenunblock', $mail['text']);
		}
	}

	public function testUnblockLinkGoesToTheLiveSite()
	{
		$this->setLiveSite(self::LiveSite);

		$responses = $this->wrongLoginsAtOnce(array('Host: '.self::ForgedHost));

		$this->assertSame(array(303 => self::Allowed, 403 => self::Logins - self::Allowed),
			$this->statusCounts($responses));
		$mails = $this->mails();
		$this->assertMailsToAdministrators($mails);
		$unblock = $this->mailsTo(self::User, $mails);
		$this->assertCount(1, $unblock, 'one unblock mail for the user');
		$this->assertNoMailNames(self::ForgedHost, $mails);
		$this->assertSame(1, preg_match('#'.preg_quote(self::LiveSite, '#').
			'/index\.php\?option=com_bfstop&view=tokenunblock&token=([0-9a-f]{40})(?![0-9a-f])#',
			$unblock[0]['text'], $link), $unblock[0]['text']);
		// the link is the one the unblock page knows (only a hash is stored)
		$this->assertSame(1, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_unblock_token WHERE token='.
			$this->db->quote(UnblockTokenRepository::hash($link[1]))));
	}

	/**
	 * One mail about the block, however many logins arrived at once, and one
	 * about each failed login, all to the administrators alone.
	 */
	private function assertMailsToAdministrators(array $mails)
	{
		$mails = $this->mailsTo(self::Administrators, $mails);
		$blocked = array_filter($mails, fn ($mail) => str_contains($mail['subject'], 'Blocked IP Address'));
		$this->assertCount(1, $blocked, 'mails about the block');
		$this->assertCount(1 + self::Allowed, $mails, 'mails to the administrators');
		foreach ($mails as $mail)
		{
			$this->assertSame(array(self::Administrators), $mail['recipients']);
		}
	}

	private function assertNoMailNames($host, array $mails)
	{
		foreach ($mails as $mail)
		{
			// the decoded text, and the headers and body as they were sent
			foreach (array('subject', 'text', 'raw') as $part)
			{
				$this->assertStringNotContainsString($host, $mail[$part], "$part of '{$mail['subject']}'");
			}
		}
	}

	private function mailsTo($address, array $mails): array
	{
		return array_values(array_filter($mails, fn ($mail) => in_array($address, $mail['recipients'], true)));
	}

	/**
	 * The mails Mailpit has received. The site sends them before it answers
	 * the request, so all are there once the logins are answered.
	 */
	private function mails(): array
	{
		$mails = array();
		foreach (json_decode($this->mailpit('messages?limit=100'), true)['messages'] as $summary)
		{
			$message = json_decode($this->mailpit('message/'.$summary['ID']), true);
			$recipients = array_merge((array) $message['To'], (array) $message['Cc'], (array) $message['Bcc']);
			$mails[] = array(
				'recipients' => array_column($recipients, 'Address'),
				'subject' => $message['Subject'],
				'text' => $message['Text'],
				'raw' => $this->mailpit('message/'.$summary['ID'].'/raw'),
			);
		}
		return $mails;
	}

	private function mailpit($path, $method = 'GET'): string
	{
		$curl = curl_init(rtrim(getenv('MAILPIT_URL'), '/').'/api/v1/'.$path);
		curl_setopt_array($curl, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method,
			CURLOPT_TIMEOUT => 10, CURLOPT_PROXY => ''));
		$response = curl_exec($curl);
		$this->assertSame(200, curl_getinfo($curl, CURLINFO_HTTP_CODE),
			"Mailpit at MAILPIT_URL: $method $path ".curl_error($curl));
		return (string) $response;
	}

	private function configurationFile()
	{
		return getenv('JOOMLA_ROOT').'/configuration.php';
	}

	/** Sets $live_site for the web server; tearDown() restores the file. */
	private function setLiveSite($url)
	{
		$this->configuration = file_get_contents($this->configurationFile());
		// Joomla leaves the file read-only when it writes it
		clearstatcache();
		$this->permissions = fileperms($this->configurationFile()) & 0777;
		chmod($this->configurationFile(), 0644);
		$changed = preg_replace('/(\$live_site\s*=\s*)\'[^\']*\';/', '${1}'.var_export($url, true).';',
			$this->configuration, 1, $count);
		$this->assertSame(1, $count, '$live_site in configuration.php');
		$this->assertNotFalse(file_put_contents($this->configurationFile(), $changed));
	}
}
