<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Integration;

use Codeling\Plugin\System\Bfstop\Service\Responder;
use Joomla\CMS\Factory;
use Joomla\CMS\Language\Text;

/**
 * The answers to a refused request as they arrive: the status, headers and
 * body of Responder::refuseBlocked() and refuseUnchecked(). (The command
 * line of BlockedRequestTest doesn't show the headers a response was sent
 * with.)
 */
class RefusalHttpTest extends HttpLoginTestCase
{
	private const Message = 'BFSTOP TEST: blocked';

	protected function setUp(): void
	{
		parent::setUp();
		Factory::getApplication()->getLanguage()->load('plg_system_bfstop', BFSTOP_PLUGIN_ROOT, 'en-GB', true);
	}

	protected function settings(): array
	{
		return array('blockedMessage' => self::Message) + parent::settings();
	}

	public function testTheBlockPage()
	{
		$this->blockTheClient();

		$response = $this->send($this->url('option=com_users&view=login'));

		$this->assertSame(403, $response['status']);
		$this->assertSame(self::Message, $response['body']);
		$this->assertSentHeaders(Responder::blockedResponseHeaders(), $response);
	}

	public function testTheBlockPageCanNameTheAddressAndBeNoError()
	{
		$this->setSettings(json_encode(array('blockedMsgShowIP' => 1, 'useHttpError' => 0) + $this->settings()));
		$this->blockTheClient();

		$response = $this->send($this->url('option=com_users&view=login'));

		$this->assertSame(200, $response['status']);
		$this->assertSame(self::Message.' '.Text::sprintf('PLG_SYSTEM_BFSTOP_BLOCKED_CLIENT_IP', '127.0.0.1'),
			$response['body']);
		$this->assertSentHeaders(Responder::blockedResponseHeaders(), $response);
	}

	public function testABlockedApiClientGetsAnApiError()
	{
		$this->blockTheClient();

		$response = $this->send($this->address('api/index.php/v1/banners'));

		$this->assertSame(403, $response['status']);
		$this->assertSame(array('application/vnd.api+json; charset=utf-8'), $response['headers']['content-type']);
		$this->assertSame(array('errors' => array(array('title' => self::Message, 'code' => 403))),
			json_decode($response['body'], true), $response['body']);
		$this->assertStringContainsString('no-store', $response['headers']['cache-control'][0]);
	}

	public function testALoginWhichCantBeCheckedIsToBeTriedAgainLater()
	{
		list($cookie, $token) = $this->visitor();

		$response = $this->withoutBlockTable(fn () => $this->send($this->url('option=com_users&task=user.login'),
			$cookie, array('username' => 'Admin', 'password' => 'wrong', $token => 1)));

		$this->assertSame(503, $response['status']);
		$this->assertSame(array('60'), $response['headers']['retry-after'] ?? null);
		$this->assertSame(Text::_('PLG_SYSTEM_BFSTOP_LOGIN_UNAVAILABLE'), $response['body']);
		$this->assertNotSame('PLG_SYSTEM_BFSTOP_LOGIN_UNAVAILABLE', $response['body']);
		$this->assertSentHeaders(Responder::blockedResponseHeaders(), $response);
	}

	private function blockTheClient()
	{
		$this->insert('#__bfstop_bannedip', array('ipaddress' => '127.0.0.1',
			'crdate' => self::minutesAgo(0), 'duration' => 60));
	}

	/** Each of the header lines $expected was sent, once and with that value. */
	private function assertSentHeaders(array $expected, array $response)
	{
		foreach ($expected as $line)
		{
			list($name, $value) = explode(': ', $line, 2);
			$this->assertSame(array($value), $response['headers'][strtolower($name)] ?? null, $name);
		}
	}

	/** @return array{status: int, headers: array<string, string[]>, body: string} */
	private function send($url, $cookie = '', ?array $post = null): array
	{
		$headers = array();
		$curl = curl_init($url);
		curl_setopt_array($curl, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIE => $cookie,
			CURLOPT_USERAGENT => 'Mozilla/5.0', CURLOPT_TIMEOUT => 30,
			CURLOPT_HEADERFUNCTION => function ($curl, $line) use (&$headers)
			{
				if (str_contains($line, ':'))
				{
					list($name, $value) = explode(':', $line, 2);
					$headers[strtolower($name)][] = trim($value);
				}
				return strlen($line);
			}));
		if ($post !== null)
		{
			curl_setopt($curl, CURLOPT_POSTFIELDS, http_build_query($post));
		}
		$body = (string) curl_exec($curl);
		return array('status' => curl_getinfo($curl, CURLINFO_HTTP_CODE), 'headers' => $headers, 'body' => $body);
	}
}
