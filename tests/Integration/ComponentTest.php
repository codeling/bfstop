<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Integration;

use Codeling\Component\Bfstop\Administrator\Controller\DisplayController;
use Codeling\Component\Bfstop\Administrator\Helper\ActionLogHelper;
use Codeling\Component\Bfstop\Administrator\Helper\DurationHelper;
use Codeling\Component\Bfstop\Administrator\Helper\HtaccessCheckHelper;
use Codeling\Component\Bfstop\Administrator\Helper\IpValidateHelper;
use Codeling\Component\Bfstop\Administrator\Helper\UnblockHelper;
use Codeling\Component\Bfstop\Administrator\Model\AllowModel;
use Codeling\Component\Bfstop\Administrator\Model\AllowlistModel;
use Codeling\Component\Bfstop\Administrator\Model\BlockModel;
use Codeling\Component\Bfstop\Administrator\Model\BlocklistModel;
use Codeling\Component\Bfstop\Administrator\Model\FailedloginlistModel;
use Codeling\Component\Bfstop\Administrator\Model\HtblocklistModel;
use Codeling\Component\Bfstop\Administrator\Model\SettingsModel;
use Codeling\Component\Bfstop\Administrator\Model\UsernamestatsModel;
use Codeling\Component\Bfstop\Site\Model\TokenunblockModel;
use Codeling\Library\Bfstop\Repository\BlockRepository;
use Codeling\Library\Bfstop\Repository\Repositories;
use Codeling\Library\Bfstop\Helper\HtaccessHelper;
use Codeling\Library\Bfstop\Helper\NginxDenyFile;
use Joomla\CMS\Factory;

/**
 * Database access of the component (component/).
 */
class ComponentTest extends IntegrationTestCase
{
	private function listCount($class)
	{
		$model = $this->componentModel($class);
		$getListQuery = new \ReflectionMethod($model, 'getListQuery');
		$this->db->setQuery($getListQuery->invoke($model));
		return count($this->db->loadObjectList());
	}

	/**
	 * Saves a new entry like the component's edit views do; the id comes
	 * empty from the form when creating a new entry
	 */
	private function saveNew($modelClass, array $data)
	{
		$model = $this->componentModel($modelClass);
		$model->getState(); // populate the state now, so it doesn't overwrite the saved id later
		$this->assertTrue($model->save(array('id' => '') + $data), implode(', ', $model->getErrors()));
		return (int) $model->getState($model->getName().'.id');
	}

	public function testTablesAndListViews()
	{
		$blockId = $this->saveNew(BlockModel::class,
			array('ipaddress' => '192.0.2.0/24', 'crdate' => '2026-01-02', 'duration' => '0'));
		$allowId = $this->saveNew(AllowModel::class,
			array('ipaddress' => '198.51.100.0/24', 'notes' => 'test'));
		$this->assertGreaterThan(0, $blockId);
		$this->assertGreaterThan(0, $allowId);
		$this->insert('#__bfstop_unblock', array('block_id' => $blockId, 'source' => 0, 'crdate' => self::minutesAgo(0)));
		$this->insert('#__bfstop_failedlogin', array('ipaddress' => '192.0.2.1', 'logtime' => self::minutesAgo(0), 'username' => 'bob', 'origin' => 0));

		$this->assertSame(1, $this->listCount(BlocklistModel::class));
		$this->assertSame(1, $this->listCount(AllowlistModel::class));
		$this->assertSame(1, $this->listCount(FailedloginlistModel::class));

		$this->componentModel(AllowlistModel::class)->remove(array($allowId), $this->logger);
		$this->assertSame(0, $this->listCount(AllowlistModel::class));
	}

	public function testPurgeFailedLogins()
	{
		$this->insert('#__bfstop_failedlogin', array('ipaddress' => '192.0.2.1', 'logtime' => self::minutesAgo(31 * 24 * 60), 'username' => 'old', 'origin' => 0));
		$this->insert('#__bfstop_failedlogin', array('ipaddress' => '192.0.2.1', 'logtime' => self::minutesAgo(0), 'username' => 'new', 'origin' => 0));
		$this->assertSame(1, $this->componentModel(FailedloginlistModel::class)->purgeOlderThan(30));
		$this->assertSame('new', $this->queryValue('SELECT username FROM #__bfstop_failedlogin'));
	}

	public function testUsernameStatistics()
	{
		$this->insert('#__bfstop_username_stats', array('username' => 'Admin', 'attempts' => 12,
			'first_attempt' => self::minutesAgo(3 * 24 * 60), 'last_attempt' => self::minutesAgo(60)));
		$this->insert('#__bfstop_username_stats', array('username' => 'old', 'attempts' => 3,
			'first_attempt' => self::minutesAgo(40 * 24 * 60), 'last_attempt' => self::minutesAgo(31 * 24 * 60)));

		$this->assertSame(2, $this->listCount(UsernamestatsModel::class));
		$model = $this->componentModel(UsernamestatsModel::class);
		$this->assertSame(12, $model->getMaxAttempts());
		$this->assertSame(1, $model->purgeNotSeenFor(30));
		$this->assertSame('Admin', $this->queryValue('SELECT username FROM #__bfstop_username_stats'));
	}

	public function testUnblockViaEmailToken()
	{
		$blockId = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.5', 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->insert('#__bfstop_unblock_token', array('token' => 'expired', 'block_id' => $blockId, 'crdate' => self::minutesAgo(4 * 24 * 60)));
		$this->insert('#__bfstop_unblock_token', array('token' => 'valid', 'block_id' => $blockId, 'crdate' => self::minutesAgo(60)));
		$helper = new Repositories($this->logger);
		$this->assertTrue($helper->blocks()->isBlocked('203.0.113.5'));

		$model = $this->componentModel(TokenunblockModel::class);
		$this->assertSame(TokenunblockModel::ResultNotFound, $model->process('expired', true, '203.0.113.5', $this->logger),
			'expired token must not unblock');
		$this->logger->errors = array(); // expected: "no block found" error
		$this->assertSame(TokenunblockModel::ResultUnblocked, $model->process('valid', true, '203.0.113.5', $this->logger));

		$this->assertFalse($helper->blocks()->isBlocked('203.0.113.5'));
		$this->assertSame(1, (int) $this->queryValue('SELECT source FROM #__bfstop_unblock WHERE block_id='.$blockId));
		$this->assertSame(0, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_unblock_token'));
	}

	public function testTokenUnblockNeedsConfirmationAndTheBlockedIp()
	{
		$ip = '203.0.113.5';
		$blockId = $this->insert('#__bfstop_bannedip', array('ipaddress' => $ip, 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->insert('#__bfstop_unblock_token', array('token' => 'valid', 'block_id' => $blockId, 'crdate' => self::minutesAgo(60)));
		$helper = new Repositories($this->logger);
		$model = $this->componentModel(TokenunblockModel::class);
		$tokens = 'SELECT COUNT(*) FROM #__bfstop_unblock_token';

		$this->assertSame(TokenunblockModel::ResultInvalid, $model->process('', true, $ip, $this->logger));

		// opening the link (what a mail scanner does) changes nothing
		$this->assertSame(TokenunblockModel::ResultConfirm, $model->process('valid', false, $ip, $this->logger));
		$this->assertTrue($helper->blocks()->isBlocked($ip));
		$this->assertSame(1, (int) $this->queryValue($tokens));

		// confirming from another IP address doesn't unblock either
		$this->assertSame(TokenunblockModel::ResultWrongIp, $model->process('valid', true, '198.51.100.9', $this->logger));
		$this->assertTrue($helper->blocks()->isBlocked($ip));
		$this->assertSame(1, (int) $this->queryValue($tokens));

		// neither does an unknown token
		$this->assertSame(TokenunblockModel::ResultNotFound, $model->process('unknown', true, $ip, $this->logger));
		$this->logger->errors = array(); // expected: "token not found" error
		$this->assertTrue($helper->blocks()->isBlocked($ip));

		$this->assertSame(TokenunblockModel::ResultUnblocked, $model->process('valid', true, $ip, $this->logger));
		$this->assertFalse($helper->blocks()->isBlocked($ip));
		$this->assertSame(0, (int) $this->queryValue($tokens));
	}

	public function testTokenUnblockHttpStatus()
	{
		$this->assertSame(400, TokenunblockModel::httpStatus(TokenunblockModel::ResultInvalid));
		$this->assertSame(403, TokenunblockModel::httpStatus(TokenunblockModel::ResultWrongIp));
		$this->assertSame(404, TokenunblockModel::httpStatus(TokenunblockModel::ResultNotFound));
		$this->assertSame(500, TokenunblockModel::httpStatus(TokenunblockModel::ResultFailed));
		// opening the link only asks for confirmation, whatever the token is
		$this->assertSame(200, TokenunblockModel::httpStatus(TokenunblockModel::ResultConfirm));
		$this->assertSame(200, TokenunblockModel::httpStatus(TokenunblockModel::ResultUnblocked));
	}

	public function testExpiredAndUsedTokensAreNotFound()
	{
		$ip = '203.0.113.5';
		$blockId = $this->insert('#__bfstop_bannedip', array('ipaddress' => $ip, 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->insert('#__bfstop_unblock_token', array('token' => 'expired', 'block_id' => $blockId, 'crdate' => self::minutesAgo(4 * 24 * 60)));
		$this->insert('#__bfstop_unblock_token', array('token' => 'used', 'block_id' => $blockId, 'crdate' => self::minutesAgo(10)));
		$model = $this->componentModel(TokenunblockModel::class);
		$this->assertSame(TokenunblockModel::ResultUnblocked, $model->process('used', true, $ip, $this->logger));
		$this->assertSame(TokenunblockModel::ResultNotFound, $model->process('used', true, $ip, $this->logger), 'used up');
		$this->assertSame(TokenunblockModel::ResultNotFound, $model->process('expired', true, $ip, $this->logger));
		$this->logger->errors = array(); // expected: "token not found" errors
	}

	public function testTokenOfABlockThatIsGoneUnblocksNothing()
	{
		// without the block, there is no address to bind the token to: it
		// must not unblock from wherever it is used
		$blockId = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.5', 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->insert('#__bfstop_unblock_token', array('token' => 'orphan', 'block_id' => $blockId, 'crdate' => self::minutesAgo(1)));
		$this->db->setQuery('DELETE FROM #__bfstop_bannedip WHERE id='.(int) $blockId);
		$this->db->execute();
		$model = $this->componentModel(TokenunblockModel::class);
		$this->assertSame(TokenunblockModel::ResultNotFound, $model->process('orphan', true, '198.51.100.9', $this->logger));
		$this->assertSame(0, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_unblock'));
		$this->logger->errors = array(); // expected: "no block found"
	}

	public function testTokenUnblockComparesIpv6AddressesNotSpellings()
	{
		$blockId = $this->insert('#__bfstop_bannedip', array('ipaddress' => '2001:db8::1', 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->insert('#__bfstop_unblock_token', array('token' => 'valid', 'block_id' => $blockId, 'crdate' => self::minutesAgo(1)));
		$model = $this->componentModel(TokenunblockModel::class);
		$this->assertSame(TokenunblockModel::ResultWrongIp, $model->process('valid', true, '2001:db8::2', $this->logger));
		$this->assertSame(TokenunblockModel::ResultUnblocked, $model->process('valid', true, '2001:0DB8:0:0:0:0:0:1', $this->logger));
	}

	public function testLogViewEscapesLogContents()
	{
		// the message of a log entry can contain what a visitor sent (e.g. a username)
		$view = new class {
			public $items;
			public function escape($string)
			{
				return htmlspecialchars((string) $string, ENT_QUOTES, 'UTF-8');
			}
		};
		$view->items = array((object) array('date' => '2026-01-01T00:00:00+00:00',
			'priority' => 'DEBUG', 'message' => 'Unknown user (<script>alert(1)</script>) blocked'));
		ob_start();
		(function ()
		{
			include BFSTOP_COMPONENT_ROOT.'/admin/tmpl/log/default_body.php';
		})->call($view);
		$html = ob_get_clean();
		$this->assertStringNotContainsString('<script>', $html);
		$this->assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $html);
	}

	public function testTokenUnblockForBlockedIpv6Network()
	{
		$blockId = $this->insert('#__bfstop_bannedip', array('ipaddress' => '2001:db8:1:2::/64', 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->insert('#__bfstop_unblock_token', array('token' => 'valid', 'block_id' => $blockId, 'crdate' => self::minutesAgo(1)));
		$model = $this->componentModel(TokenunblockModel::class);
		$this->assertSame(TokenunblockModel::ResultWrongIp, $model->process('valid', true, '2001:db8:1:3::1', $this->logger));
		$this->assertSame(TokenunblockModel::ResultWrongIp, $model->process('valid', true, '203.0.113.5', $this->logger));
		$this->assertSame(TokenunblockModel::ResultUnblocked, $model->process('valid', true, '2001:db8:1:2:abcd::77', $this->logger));
	}

	private function formRuleResult($rule, $value, $blockMode = 'full')
	{
		$class = 'Codeling\\Component\\Bfstop\\Administrator\\Rule\\'.$rule.'Rule';
		$rule = new $class();
		return $rule->test(new \SimpleXMLElement('<field name="x" />'), $value, null,
			new \Joomla\Registry\Registry(array('params' => array('blockMode' => $blockMode))));
	}

	public function testNginxDenyFileRule()
	{
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin', 'en-GB', true);
		$test = fn ($value) => $this->formRuleResult('Nginxdenyfile', $value);
		$dir = sys_get_temp_dir().'/bfstop-rule-'.bin2hex(random_bytes(4));
		mkdir($dir);
		file_put_contents($dir.'/own.conf', NginxDenyFile::Header."\ndeny 203.0.113.5;\n");
		file_put_contents($dir.'/site.conf', "server { }\n");
		try
		{
			foreach (array('', '  ', $dir.'/new.conf', ' '.$dir."/new.conf\n", $dir.'/own.conf') as $value)
			{
				$this->assertTrue($test($value), json_encode($value));
			}
			// each problem of the file with its own message
			foreach (array('PATH' => array('bfstop.conf', $dir.'/bfstop.txt', 'phar://'.$dir.'/x.conf'),
				'DIRECTORY' => array($dir.'/none/bfstop.conf'), 'FOREIGN' => array($dir.'/site.conf')) as $problem => $values)
			{
				foreach ($values as $value)
				{
					$result = $test($value);
					$this->assertInstanceOf(\UnexpectedValueException::class, $result, $value);
					$key = 'COM_BFSTOP_SETTINGS_NGINX_DENY_FILE_'.$problem;
					$this->assertSame(\Joomla\CMS\Language\Text::sprintf($key, $value, NginxDenyFile::Suffix),
						$result->getMessage(), $value);
					$this->assertStringNotContainsString('COM_BFSTOP', $result->getMessage());
				}
			}
			// the message is shown as HTML
			$message = $test('/none/<img src=x>.conf')->getMessage();
			$this->assertStringNotContainsString('<img', $message);
			$this->assertStringContainsString('&lt;img', $message);

			// and the settings form asks the rule
			$valid = array('enabledForOrigin' => array('1'), 'blockMode' => 'full');
			$this->assertTrue(SettingsModel::settingsForm()->validate(array('params' => $valid +
				array('nginxDenyFile' => $dir.'/new.conf'))));
			$this->assertFalse(SettingsModel::settingsForm()->validate(array('params' => $valid +
				array('nginxDenyFile' => $dir.'/site.conf'))));
		}
		finally
		{
			unlink($dir.'/own.conf');
			unlink($dir.'/site.conf');
			rmdir($dir);
		}
	}

	public function testHtaccessPathRule()
	{
		$test = fn ($value, $mode = 'full') => $this->formRuleResult('Htaccesspath', $value, $mode);
		$this->assertTrue($test(''));
		$this->assertTrue($test(sys_get_temp_dir(), 'htaccess'));
		$this->assertTrue($test('/does/not/exist', 'full'), 'only has to exist if .htaccess is used for blocking');
		$this->assertInstanceOf(\UnexpectedValueException::class, $test('/does/not/exist', 'htaccess'));
		foreach (array('phar:///tmp/x.phar', 'ftp://example.org/', "/tmp\n", "/tmp\0") as $path)
		{
			$this->assertInstanceOf(\UnexpectedValueException::class, $test($path, 'full'), $path);
			$this->assertInstanceOf(\UnexpectedValueException::class, $test($path, 'htaccess'), $path);
		}
	}

	public function testGeoDbPathRule()
	{
		$test = fn ($value) => $this->formRuleResult('Geodbpath', $value);
		$this->assertTrue($test(''));
		$this->assertTrue($test('/var/lib/GeoLite2-City.mmdb'));
		$this->assertTrue($test('relative/path/GeoLite2-Country.MMDB'));
		foreach (array('/var/lib/GeoLite2.txt', '/etc/passwd', 'phar:///tmp/x.phar/y.mmdb', 'file:///etc/x.mmdb',
			"/x/y.mmdb\n", "/x/y.mmdb\0.txt", '/x/y.mmdb.php') as $path)
		{
			$this->assertInstanceOf(\UnexpectedValueException::class, $test($path), $path);
		}
	}

	public function testWarnsAboutAdminUserCaseInsensitively()
	{
		// tests/ci/install-joomla.sh creates the super user as "Admin"
		$app = Factory::getApplication();
		$app->getMessageQueue(true);
		$controller = new DisplayController(array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop'), self::componentFactory(), $app, $app->getInput());
		$controller->warnIfAdminUserExists();
		$this->assertCount(1, $app->getMessageQueue(true));
	}

	public function testMessagesEscapeWhatWasTypedIn()
	{
		// Joomla shows the messages as HTML
		$app = Factory::getApplication();
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
		$app->getMessageQueue(true);
		$evil = '<script>alert(1)</script>';
		$messages = IpValidateHelper::rangeError($evil).IpValidateHelper::rangeError('203.0.113.0/'.$evil).
			IpValidateHelper::currentIpError($evil);
		$this->assertStringNotContainsString('<script>', $messages);
		$this->assertStringContainsString('&lt;script&gt;', $messages);
	}

	public function testSettingsOnlyTakeTheValuesTheyOffer()
	{
		// a part to be active for has to be ticked
		$valid = array('enabledForOrigin' => array('1', '4'));
		$form = SettingsModel::settingsForm();
		$this->assertTrue($form->validate(array('params' => $valid + array('blockMode' => 'htaccess', 'blockNumber' => '10',
			'accountAttackPoints' => '3', 'emailaddress' => 'a@example.org; b@example.org'))));
		foreach (array(array('blockMode', 'everything'), array('accountAttackPoints', '100000'), array('blockNumber', '-3'),
			array('ipv6PrefixLength', '0'), array('unknownUsernameMode', 'x'), array('maxBlocksBefore', '7'),
			array('enabledForOrigin', array('3')), array('enabledForOrigin', '')) as list($name, $value))
		{
			$this->assertFalse(SettingsModel::settingsForm()->validate(array('params' => array($name => $value) + $valid)),
				"$name=".json_encode($value));
		}
		$this->assertFalse(SettingsModel::settingsForm()->validate(array('params' => array('blockNumber' => '10'))),
			'no part ticked');
	}

	public function testActiveForIsStoredAsABitmask()
	{
		// the form has a checkbox per part, the plugin reads (and 1.x stored)
		// their sum
		$this->assertSame(array('enabledForOrigin' => array('1', '4')),
			SettingsModel::paramsForForm(array('enabledForOrigin' => 5)));
		$this->assertSame(array('enabledForOrigin' => array('2')),
			SettingsModel::paramsForForm(array('enabledForOrigin' => '2')));
		$this->assertSame(array('blockNumber' => 7, 'enabledForOrigin' => array('1', '2', '4')),
			SettingsModel::paramsForForm(array('blockNumber' => 7)), 'never saved: the default');
		$this->assertSame(array('enabledForOrigin' => 5),
			SettingsModel::paramsForStorage(array('enabledForOrigin' => array('4', '1'))));
		$this->assertSame(array('blockNumber' => 7), SettingsModel::paramsForStorage(array('blockNumber' => 7)));
		// never active for nothing: without a part, the plugin's default applies
		$this->assertSame(array(), SettingsModel::paramsForStorage(array('enabledForOrigin' => array())));
		$this->assertSame(array(), SettingsModel::paramsForStorage(array('enabledForOrigin' => array('8'))));
		// and the form ticks the parts of the stored bitmask
		$form = SettingsModel::settingsForm();
		$form->bind(array('params' => SettingsModel::paramsForForm(array('enabledForOrigin' => 5))));
		$html = $form->getInput('enabledForOrigin', 'params');
		$this->assertSame(3, preg_match_all('/<input type="checkbox"/', $html), $html);
		$this->assertSame(array('1', '4'), preg_match_all('/<input type="checkbox"[^>]*value="(\d)"[^>]*checked/', $html, $m) ? $m[1] : array(), $html);

		$original = $this->getSettings();
		try
		{
			$this->setSettings(json_encode(array('enabledForOrigin' => 3)));
			$model = $this->componentModel(SettingsModel::class);
			$model->getState();
			$formData = (new \ReflectionMethod($model, 'loadFormData'))->invoke($model);
			$this->assertSame(array('1', '2'), $formData->params['enabledForOrigin']);
			$this->assertTrue($model->save(array('params' => array('enabledForOrigin' => array('2', '4')))),
				implode(', ', $model->getErrors()));
			$this->assertSame(6, json_decode($this->getSettings(), true)['enabledForOrigin']);
		}
		finally
		{
			$this->setSettings($original);
		}
	}

	public function testEveryListAndIntegerSettingIsValidatedAgainstItsOptions()
	{
		$xml = simplexml_load_file(BFSTOP_COMPONENT_ROOT.'/admin/forms/settings.xml');
		$fields = $xml->xpath('//field[@type="list" or @type="integer" or @type="checkboxes"]');
		$this->assertGreaterThan(30, count($fields));
		foreach ($fields as $field)
		{
			$this->assertSame('options', (string) $field['validate'], (string) $field['name']);
		}
		// no two options of a list with the same value
		foreach ($xml->xpath('//field[@type="list"]') as $field)
		{
			$values = array();
			foreach ($field->option as $option)
			{
				$values[] = (string) $option['value'];
			}
			$this->assertSame($values, array_values(array_unique($values)), (string) $field['name']);
		}
	}

	public function testNotificationAddressesAreChecked()
	{
		$test = fn ($value) => $this->formRuleResult('Emaillist', $value);
		$this->assertTrue($test(''));
		$this->assertTrue($test('a@example.org'));
		$this->assertTrue($test(' a@example.org ; b@example.org '));
		foreach (array('a@example.org;', 'nobody', "a@example.org\r\nBcc: x@example.org", 'a@example.org,b@example.org') as $value)
		{
			$this->assertInstanceOf(\UnexpectedValueException::class, $test($value), $value);
		}
		$message = $test('<b>x</b>')->getMessage();
		$this->assertStringNotContainsString('<b>', $message);
	}

	public function testRemovingFromTheAllowlist()
	{
		$a = $this->insert('#__bfstop_allowlist', array('ipaddress' => '203.0.113.1', 'notes' => ''), 'id');
		$b = $this->insert('#__bfstop_allowlist', array('ipaddress' => '203.0.113.2', 'notes' => ''), 'id');
		$model = $this->componentModel(AllowlistModel::class);
		// whatever the request sent in cid[] is made into numbers: only $a is meant
		$message = $model->remove(array((string) $a, 'x', '0; DELETE FROM #__bfstop_allowlist'), $this->logger);
		$this->assertNotSame('', $message);
		$this->assertSame(array('203.0.113.2'), $this->db->setQuery('SELECT ipaddress FROM #__bfstop_allowlist')->loadColumn());
		$this->assertNotSame($message, $model->remove(array(), $this->logger));
	}

	public function testUnblockWithoutResultStillReportsFailure()
	{
		// an exception while unblocking must not leave the result undefined
		$this->assertFalse((new Repositories($this->logger))->blocks()->lift(array(), BlockRepository::LiftedByAdministrator));
		$this->assertTrue($this->logger->hasMessage(\Joomla\CMS\Log\Log::ERROR, 'No blocks given'));
		$this->logger->errors = array();
	}

	public function testUnblockingSeveralBlocksSkipsThoseAlreadyLifted()
	{
		$ids = array();
		foreach (array('203.0.113.70', '203.0.113.71', '203.0.113.72') as $ip)
		{
			$ids[] = $this->insert('#__bfstop_bannedip', array('ipaddress' => $ip, 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		}
		$this->insert('#__bfstop_unblock', array('block_id' => $ids[0], 'source' => 0, 'crdate' => self::minutesAgo(5)));
		// the one which was lifted already used to end the loop: the others
		// selected with it stayed blocked
		$this->assertTrue((new Repositories($this->logger))->blocks()->lift($ids, BlockRepository::LiftedByAdministrator));
		$helper = new Repositories($this->logger);
		$this->assertFalse($helper->blocks()->isBlocked('203.0.113.71'));
		$this->assertFalse($helper->blocks()->isBlocked('203.0.113.72'));
		$this->assertSame(3, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_unblock'));
	}

	public function testUnblockingTakesTheAddressOutOfTheHtaccessFile()
	{
		// the web server rejects an address as long as it is in the file - not
		// until the plugin's next maintenance, up to a day later
		$dir = sys_get_temp_dir().'/bfstop-unblock-'.bin2hex(random_bytes(4));
		mkdir($dir);
		$params = $this->getSettings();
		try
		{
			$this->setSettings(json_encode(array('blockMode' => 'htaccess', 'htaccessPath' => $dir)));
			$block = function ($ip)
			{
				return $this->insert('#__bfstop_bannedip', array('ipaddress' => $ip, 'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
			};
			$byBackend = $block('203.0.113.60');
			$block('203.0.113.61');
			$byToken = $block('203.0.113.62');
			$this->insert('#__bfstop_unblock_token', array('token' => 'valid', 'block_id' => $byToken, 'crdate' => self::minutesAgo(1)));
			$htaccess = new HtaccessHelper($dir, $this->logger);
			foreach (array('203.0.113.60', '203.0.113.61', '203.0.113.62', '203.0.113.63') as $ip)
			{
				$htaccess->denyIP($ip);              // .63: added by hand, no block in the database
			}

			$this->componentModel(BlocklistModel::class)->unblock(array($byBackend), $this->logger);
			$this->assertSame(array('203.0.113.61', '203.0.113.62', '203.0.113.63'), $htaccess->getDeniedIPs());

			$this->assertSame(TokenunblockModel::ResultUnblocked,
				$this->componentModel(TokenunblockModel::class)->process('valid', true, '203.0.113.62', $this->logger));
			$this->assertSame(array('203.0.113.61', '203.0.113.63'), $htaccess->getDeniedIPs());

			// an IPv6 client is blocked by its /56, the file has its /64 (see
			// HtaccessHelper::entryFor()): unblocking the /56 takes that out
			$byBackend = $block('2001:db8:5::/56');
			$byToken = $block('2001:db8:6::/56');
			$this->insert('#__bfstop_unblock_token', array('token' => 'valid6', 'block_id' => $byToken, 'crdate' => self::minutesAgo(1)));
			$htaccess->denyIP('2001:db8:5:1::/64');
			$htaccess->denyIP('2001:db8:6:9::/64');
			$this->componentModel(BlocklistModel::class)->unblock(array($byBackend), $this->logger);
			$this->assertSame(array('203.0.113.61', '203.0.113.63', '2001:db8:6:9::/64'), $htaccess->getDeniedIPs());
			$this->assertSame(TokenunblockModel::ResultUnblocked,
				$this->componentModel(TokenunblockModel::class)->process('valid6', true, '2001:db8:6:9::1', $this->logger));
			$this->assertSame(array('203.0.113.61', '203.0.113.63'), $htaccess->getDeniedIPs());
		}
		finally
		{
			$this->setSettings($params);
			@unlink($dir.'/.htaccess');
			@rmdir($dir);
		}
	}

	public function testHtaccessBlockListPagesIncludingAll()
	{
		$dir = sys_get_temp_dir().'/bfstop-htlist-'.bin2hex(random_bytes(4));
		mkdir($dir);
		$params = $this->getSettings();
		try
		{
			$this->setSettings(json_encode(array('blockMode' => 'htaccess', 'htaccessPath' => $dir)));
			$htaccess = new HtaccessHelper($dir, $this->logger);
			foreach (array('203.0.113.3', '203.0.113.1', '203.0.113.2') as $ip)
			{
				$htaccess->denyIP($ip);
			}
			$items = function ($start, $limit)
			{
				$model = $this->componentModel(HtblocklistModel::class);
				$model->getState(); // populated now, not over what is set below
				$model->setState('list.direction', 'ASC');
				$model->setState('list.start', $start);
				$model->setState('list.limit', $limit);
				return $model->getItems();
			};
			// "All" is a limit of 0: every entry, not none
			$this->assertSame(array('203.0.113.1', '203.0.113.2', '203.0.113.3'), $items(0, 0));
			$this->assertSame(array('203.0.113.1', '203.0.113.2'), $items(0, 2));
			$this->assertSame(array('203.0.113.3'), $items(2, 2));
		}
		finally
		{
			$this->setSettings($params);
			@unlink($dir.'/.htaccess');
			@rmdir($dir);
		}
	}

	public function testSettingsAndLogViewsNeedTheAdminPermission()
	{
		if (!defined('JPATH_COMPONENT'))
		{
			// the base class of Joomla's views still needs it
			define('JPATH_COMPONENT', JPATH_ADMINISTRATOR.'/components/com_bfstop');
		}
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		$guest = new \Joomla\CMS\User\User();
		$app->loadIdentity($guest);
		try
		{
			foreach (array(\Codeling\Component\Bfstop\Administrator\View\Settings\HtmlView::class,
				\Codeling\Component\Bfstop\Administrator\View\Log\HtmlView::class) as $class)
			{
				$view = new $class();
				try
				{
					$view->display();
					$this->fail($class.' was shown to a user without permission');
				}
				catch (\Joomla\CMS\Access\Exception\NotAllowed $e)
				{
					$this->assertSame(403, $e->getCode());
				}
			}
		}
		finally
		{
			$app->loadIdentity($original);
		}
	}

	/**
	 * The plugin only takes entries out of the .htaccess file which blocks:
	 * the file which did until the settings were changed would keep refusing
	 * the addresses for good, also once their blocks are over or lifted.
	 */
	public function testTheHtaccessFileWhichNoLongerBlocksIsTidiedWhenTheSettingsAreSaved()
	{
		$former = sys_get_temp_dir().'/bfstop-former-'.bin2hex(random_bytes(4));
		$other = sys_get_temp_dir().'/bfstop-other-'.bin2hex(random_bytes(4));
		mkdir($former);
		mkdir($other);
		$original = $this->getSettings();
		$this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.80', 'crdate' => self::minutesAgo(10), 'duration' => 60));
		$this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.81', 'crdate' => self::minutesAgo(120), 'duration' => 60));
		$htaccess = new HtaccessHelper($former, $this->logger);
		$fill = function () use ($htaccess)
		{
			foreach (array('203.0.113.80', '203.0.113.81', '203.0.113.82') as $ip)
			{
				$htaccess->denyIP($ip);              // .82: added by hand, no block in the database
			}
		};
		$save = function (array $stored, array $params)
		{
			$this->setSettings(json_encode($stored));
			$model = $this->componentModel(SettingsModel::class);
			$model->getState();
			$this->assertTrue($model->save(array('params' => $params + array('logLevel' => 8))), implode(', ', $model->getErrors()));
		};
		$blocking = array('blockMode' => 'htaccess', 'htaccessPath' => $former);
		try
		{
			$fill();
			$save($blocking, $blocking + array('blockNumber' => 8));
			$this->assertSame(array('203.0.113.80', '203.0.113.81', '203.0.113.82'), $htaccess->getDeniedIPs(), 'still the file which blocks');
			$save($blocking, array('blockMode' => 'htaccess', 'htaccessPath' => $former.'/'));
			$this->assertSame(array('203.0.113.80', '203.0.113.81', '203.0.113.82'), $htaccess->getDeniedIPs(), 'the same directory');

			$save($blocking, array('blockMode' => 'htaccess', 'htaccessPath' => $other));
			$this->assertSame(array('203.0.113.82'), $htaccess->getDeniedIPs(), 'another file');

			$fill();
			$save($blocking, array('blockMode' => 'loginonly', 'htaccessPath' => $former));
			$this->assertSame(array('203.0.113.82'), $htaccess->getDeniedIPs(), 'another blocking mode');
			$this->assertTrue((new Repositories($this->logger))->blocks()->isBlocked('203.0.113.80'), 'the block stays in the database');

			// what the file holds of the time it blocked comes out with an
			// unblock as well
			$fill();
			$this->setSettings(json_encode(array('blockMode' => 'full', 'htaccessPath' => $former)));
			UnblockHelper::removeLiftedHtaccessBlocks($this->logger);
			$this->assertSame(array('203.0.113.82'), $htaccess->getDeniedIPs());

			$this->assertNull(SettingsModel::formerHtaccessDirectory(array('blockMode' => 'full'), array('blockMode' => 'htaccess')));
			$this->assertNull(SettingsModel::formerHtaccessDirectory(array('blockMode' => 'htaccess'),
				array('blockMode' => 'htaccess', 'htaccessPath' => JPATH_ROOT)), 'no path is the site\'s root');
			$this->assertSame(JPATH_ROOT, SettingsModel::formerHtaccessDirectory(array('blockMode' => 'htaccess', 'htaccessPath' => ''),
				array('blockMode' => 'off')));

			if (!function_exists('posix_geteuid') || posix_geteuid() !== 0)
			{
				Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin', 'en-GB', true);
				Factory::getApplication()->getMessageQueue(true);
				$fill();
				chmod($former.'/.htaccess', 0444);
				chmod($former, 0555);
				$save($blocking, array('blockMode' => 'full', 'htaccessPath' => $former));
				$messages = array_map(function ($message) { return $message['message']; },
					Factory::getApplication()->getMessageQueue(true));
				$this->assertContains(\Joomla\CMS\Language\Text::sprintf('COM_BFSTOP_SETTINGS_HTACCESS_NOT_TIDIED',
					htmlspecialchars($former.'/.htaccess', ENT_QUOTES, 'UTF-8')), $messages);
				$this->assertCount(3, $htaccess->getDeniedIPs());
			}
		}
		finally
		{
			$this->setSettings($original);
			foreach (array($former, $other) as $dir)
			{
				@chmod($dir, 0755);
				@chmod($dir.'/.htaccess', 0644);
				@unlink($dir.'/.htaccess');
				@rmdir($dir);
			}
		}
	}

	/** com_actionlogs' params and whether the component is in its list of extensions */
	private function actionLogsState(): array
	{
		return array(
			$this->queryValue("SELECT params FROM #__extensions WHERE type='component' AND element='com_actionlogs'"),
			(int) $this->queryValue("SELECT COUNT(*) FROM #__action_logs_extensions WHERE extension='com_bfstop'"),
		);
	}

	private function restoreActionLogsState(array $state): void
	{
		$this->db->setQuery('UPDATE #__extensions SET params='.$this->db->quote((string) $state[0]).
			" WHERE type='component' AND element='com_actionlogs'")->execute();
		$this->db->setQuery("DELETE FROM #__action_logs_extensions WHERE extension='com_bfstop'")->execute();
		if ($state[1] > 0)
		{
			$this->db->setQuery("INSERT INTO #__action_logs_extensions (extension) VALUES ('com_bfstop')")->execute();
		}
		$this->db->setQuery("DELETE FROM #__action_logs WHERE extension='com_bfstop'")->execute();
		// ComponentHelper keeps the params it read
		(new \ReflectionProperty(\Joomla\CMS\Component\ComponentHelper::class, 'components'))->setValue(null, array());
	}

	private function loggedExtensions(): array
	{
		$params = json_decode((string) $this->queryValue(
			"SELECT params FROM #__extensions WHERE type='component' AND element='com_actionlogs'"), true) ?: array();
		return (array) ($params['loggable_extensions'] ?? array());
	}

	public function testTheInstallationRegistersWithTheUserActionsLog()
	{
		require_once BFSTOP_COMPONENT_ROOT.'/installscript.php';
		$state = $this->actionLogsState();
		try
		{
			\com_bfstopInstallerScript::unregisterFromActionLogs($this->db);
			$this->assertSame(0, $this->actionLogsState()[1]);
			$this->assertNotContains('com_bfstop', $this->loggedExtensions());

			$this->assertTrue(\com_bfstopInstallerScript::registerWithActionLogs($this->db), 'new to the list');
			$this->assertSame(1, $this->actionLogsState()[1]);
			$this->assertContains('com_bfstop', $this->loggedExtensions(), 'and recorded');
			$this->assertContains('com_users', $this->loggedExtensions(), "Joomla's own stay");
			$this->assertFalse(\com_bfstopInstallerScript::registerWithActionLogs($this->db), 'once');

			// an administrator unticked it: an update leaves that as it is
			\com_bfstopInstallerScript::unregisterFromActionLogs($this->db);
			$this->db->setQuery("INSERT INTO #__action_logs_extensions (extension) VALUES ('com_bfstop')")->execute();
			$this->assertFalse(\com_bfstopInstallerScript::registerWithActionLogs($this->db));
			$this->assertNotContains('com_bfstop', $this->loggedExtensions());
		}
		finally
		{
			$this->restoreActionLogsState($state);
		}
	}

	/**
	 * With nobody logged in (the console, a block lifted by its unblock
	 * link), com_actionlogs' model asks itself for the current user: it has
	 * to be given one, Joomla 7 won't do without - and log() only notes
	 * errors, so the entry would be missing from then on.
	 */
	public function testWhatHappensWithNobodyLoggedInGoesToTheUserActionsLog()
	{
		require_once BFSTOP_COMPONENT_ROOT.'/installscript.php';
		$state = $this->actionLogsState();
		$app = Factory::getApplication();
		$identity = $app->getIdentity();
		try
		{
			\com_bfstopInstallerScript::unregisterFromActionLogs($this->db);
			\com_bfstopInstallerScript::registerWithActionLogs($this->db);
			(new \ReflectionProperty(\Joomla\CMS\Component\ComponentHelper::class, 'components'))->setValue(null, array());
			$this->db->setQuery("DELETE FROM #__action_logs WHERE extension='com_bfstop'")->execute();
			$app->loadIdentity(new \Joomla\CMS\User\User());

			$deprecations = array();
			set_error_handler(function ($severity, $message) use (&$deprecations)
			{
				$deprecations[] = $message;
				return true;
			}, E_USER_DEPRECATED);
			try
			{
				ActionLogHelper::log('log_cleared');
			}
			finally
			{
				restore_error_handler();
			}

			$this->assertSame(array(), array_values(preg_grep('/must be set/i', $deprecations)));
			$this->assertSame(1, (int) $this->queryValue(
				"SELECT COUNT(*) FROM #__action_logs WHERE extension='com_bfstop' AND user_id=0"));
		}
		finally
		{
			$app->loadIdentity($identity);
			$this->restoreActionLogsState($state);
		}
	}

	public function testWhatAdministratorsDoGoesToTheUserActionsLog()
	{
		require_once BFSTOP_COMPONENT_ROOT.'/installscript.php';
		$state = $this->actionLogsState();
		$logged = function ()
		{
			$this->db->setQuery("SELECT message_language_key, message FROM #__action_logs WHERE extension='com_bfstop' ORDER BY id");
			return $this->db->loadObjectList();
		};
		try
		{
			\com_bfstopInstallerScript::unregisterFromActionLogs($this->db);
			\com_bfstopInstallerScript::registerWithActionLogs($this->db);
			(new \ReflectionProperty(\Joomla\CMS\Component\ComponentHelper::class, 'components'))->setValue(null, array());
			$this->db->setQuery("DELETE FROM #__action_logs WHERE extension='com_bfstop'")->execute();
			$this->assertTrue(ActionLogHelper::isEnabled());

			$id = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.77',
				'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
			$this->componentModel(BlocklistModel::class)->unblock(array($id), $this->logger);
			$rows = $logged();
			$this->assertCount(1, $rows);
			$this->assertSame('COM_BFSTOP_ACTIONLOG_BLOCKS_LIFTED', $rows[0]->message_language_key);
			$message = json_decode($rows[0]->message, true);
			$this->assertSame('blocks_lifted', $message['action']);
			$this->assertSame('203.0.113.77', $message['ipaddresses']);

			// not among the extensions the User Actions Log records: nothing
			\com_bfstopInstallerScript::unregisterFromActionLogs($this->db);
			(new \ReflectionProperty(\Joomla\CMS\Component\ComponentHelper::class, 'components'))->setValue(null, array());
			$this->assertFalse(ActionLogHelper::isEnabled());
			ActionLogHelper::log('log_cleared');
			$this->assertCount(1, $logged());
		}
		finally
		{
			$this->restoreActionLogsState($state);
		}
	}

	public function testTheHtaccessCheckTriesAProbe()
	{
		$root = sys_get_temp_dir().'/bfstop-check-'.bin2hex(random_bytes(4));
		mkdir($root.'/sub', 0755, true);
		try
		{
			$check = HtaccessCheckHelper::class;
			$this->assertSame('https://example.org', $check::urlOf($root, $root, 'https://example.org/'));
			$this->assertSame('https://example.org/site/sub', $check::urlOf($root.'/sub', $root, 'https://example.org/site/'));
			$this->assertNull($check::urlOf(dirname($root), $root, 'https://example.org/'), 'outside the site');
			$this->assertNull($check::urlOf($root.'-other', $root, 'https://example.org/'), 'a name which only starts the same');

			// a server which answers like Apache honouring the probe's .htaccess
			$requests = array();
			$server = function ($deny, $allow = 200, $body = null) use ($root, &$requests)
			{
				return function ($url) use ($root, $deny, $allow, $body, &$requests)
				{
					$requests[] = $url;
					$this->assertMatchesRegularExpression('#^https://example\.org/sub/bfstop-check-[0-9a-f]{32}/probe\.html\?(allow|deny)=[0-9a-f]{32}$#', $url);
					preg_match('#/(bfstop-check-[0-9a-f]{32})/probe\.html\?(allow|deny)=#', $url, $m);
					$dir = $root.'/sub/'.$m[1];
					$this->assertFileExists($dir.'/.htaccess', 'the probe is there while it is requested');
					return $m[2] === 'deny' ? array($deny, 'Forbidden') : array($allow, $body ?? file_get_contents($dir.'/probe.html'));
				};
			};
			$run = fn ($fetch) => $check::run($root.'/sub', $fetch, $root, 'https://example.org/');
			$this->assertSame(array($check::Effective, '403'), $run($server(403)));
			$this->assertCount(2, $requests);
			$this->assertSame(array($check::Ignored, '200'), $run($server(200)));
			$this->assertSame(array($check::Broken, '500'), $run($server(500)));
			$this->assertSame(array($check::Broken, '500'), $run($server(403, 500)), 'the first request already');
			$this->assertSame(array($check::Unknown, '401'), $run($server(403, 401)), 'something else in the way');
			$this->assertSame(array($check::Unknown, '200'), $run($server(403, 200, 'a login page')), 'not the probe');
			$this->assertSame(array($check::Unknown, 'request'), $run(fn ($url) => null));
			$this->assertSame(array($check::Unknown, 'outside'), $check::run(dirname($root), $server(403), $root, 'https://example.org/'));
			// the probe is gone again, whatever the outcome
			$this->assertSame(array(), glob($root.'/sub/bfstop-check-*'));

			Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
			$controller = \Codeling\Component\Bfstop\Administrator\Controller\SettingsController::class;
			list($message, $type) = $controller::htaccessCheckMessage(array($check::Effective, '403'), '/var/www/<site>');
			$this->assertSame('message', $type);
			$this->assertStringContainsString('/var/www/&lt;site&gt;', $message);
			list($message, $type) = $controller::htaccessCheckMessage(array($check::Unknown, '404'), '/var/www');
			$this->assertSame('warning', $type);
			$this->assertStringContainsString('404', $message);
			$this->assertStringNotContainsString('COM_BFSTOP_', $message, 'translated');
			list($message) = $controller::htaccessCheckMessage(array($check::Unknown, 'outside'), '/var/www');
			$this->assertStringNotContainsString('COM_BFSTOP_', $message);
		}
		finally
		{
			foreach (glob($root.'/sub/bfstop-check-*') ?: array() as $dir)
			{
				HtaccessHelper::removeProbe($dir);
			}
			@rmdir($root.'/sub');
			@rmdir($root);
		}
	}

	public function testTheUserActionsLogNamesTheChangedSettings()
	{
		$this->assertSame(array('blockNumber', 'emailaddress', 'useProxy'), SettingsModel::changedSettings(
			array('blockNumber' => 10, 'emailaddress' => 'a@example.org', 'useProxy' => '0', 'blockMode' => 'full'),
			array('blockNumber' => '5', 'emailaddress' => 'b@example.org', 'blockMode' => 'full', 'useProxy' => '1')));
		$this->assertSame(array(), SettingsModel::changedSettings(array('blockNumber' => 10), array('blockNumber' => '10')),
			'5 and "5" are the same');
		$this->assertSame(array('enabledForOrigin', 'new'), SettingsModel::changedSettings(
			array('enabledForOrigin' => 7), array('new' => 'x')));
	}

	public function testInstallerScriptHintAndVersionCheck()
	{
		require_once BFSTOP_COMPONENT_ROOT.'/installscript.php';
		$app = \Joomla\CMS\Factory::getApplication();
		$adapter = $this->createMock(\Joomla\CMS\Installer\InstallerAdapter::class);
		$adapter->method('getName')->willReturn('com_bfstop');
		$adapter->method('getManifest')->willReturn(simplexml_load_file(BFSTOP_COMPONENT_ROOT.'/bfstop.xml'));
		$script = new \com_bfstopInstallerScript($adapter);
		$app->getMessageQueue(true);

		// what to do now (the setup assistant) is said by the plugin's script;
		// the component adds the post-installation message which stays until
		// the setup is complete, once
		$this->db->setQuery("DELETE FROM #__postinstall_messages WHERE title_key='COM_BFSTOP_POSTINSTALL_SETUP_TITLE'")->execute();
		$script->postflight('install', $adapter);
		$script->postflight('update', $adapter);
		$this->assertSame(array(), $app->getMessageQueue(true));
		$this->assertSame(1, (int) $this->queryValue("SELECT COUNT(*) FROM #__postinstall_messages ".
			"WHERE title_key='COM_BFSTOP_POSTINSTALL_SETUP_TITLE' AND type='action' AND enabled=1"));
		require_once BFSTOP_COMPONENT_ROOT.'/admin/postinstall/setup.php';
		$this->assertTrue(com_bfstop_postinstall_setup_condition(), 'the setup is not complete');
		$this->insert('#__bfstop_state', array('name' => 'setup', 'value' => json_encode(array('completed' => time())),
			'changed' => self::minutesAgo(0)));
		$this->assertFalse(com_bfstop_postinstall_setup_condition(), 'the setup is complete');

		$cache = $this->queryValue("SELECT manifest_cache FROM #__extensions WHERE type='component' AND element='com_bfstop'");
		try
		{
			$this->assertTrue($script->preflight('update', $adapter));
			$newer = json_decode((string) $cache, true) ?: array();
			$newer['version'] = '99.0.0';
			$this->db->setQuery('UPDATE #__extensions SET manifest_cache='.$this->db->quote(json_encode($newer)).
				" WHERE type='component' AND element='com_bfstop'");
			$this->db->execute();
			$this->assertFalse($script->preflight('update', $adapter), 'replaced a newer version');
		}
		finally
		{
			$this->db->setQuery('UPDATE #__extensions SET manifest_cache='.$this->db->quote($cache).
				" WHERE type='component' AND element='com_bfstop'");
			$this->db->execute();
			$app->getMessageQueue(true);
		}
	}

	public function testUnsavedSettingsAreWhatTheSettingsPageShows()
	{
		// the plugin is enabled by the installation: until the settings are
		// saved it must behave like the page says
		$xml = simplexml_load_file(BFSTOP_COMPONENT_ROOT.'/admin/forms/settings.xml');
		foreach (\Codeling\Library\Bfstop\Settings::Defaults as $name => $default)
		{
			$field = $xml->xpath('//field[@name="'.$name.'"]');
			$this->assertCount(1, $field, $name);
			if ($name === 'enabledForOrigin')
			{
				// checkboxes, stored as a bitmask
				$this->assertSame($default, \Codeling\Library\Bfstop\Origin::mask(
					explode(',', (string) $field[0]['default'])), $name);
				continue;
			}
			$this->assertSame((string) $default, (string) $field[0]['default'], $name);
		}
	}

	public function testEditViewsRegisterTheirStylesheetsAsRealFiles()
	{
		// a path with a leading slash would become "//administrator/...", a link to another host
		foreach (array('Allow' => 'block', 'Block' => 'block', 'Htblock' => 'htblock') as $view => $folder)
		{
			$source = file_get_contents(BFSTOP_COMPONENT_ROOT.'/admin/src/View/'.$view.'/HtmlView.php');
			$this->assertSame(1, preg_match("#registerAndUseStyle\(\s*'([\w.]+)',\s*'([^']+)'\)#", $source, $m), $view);
			$this->assertFileExists(BFSTOP_COMPONENT_ROOT.'/admin/'.substr($m[2], strlen('administrator/components/com_bfstop/')), $view);
			$wa = new \Joomla\CMS\WebAsset\WebAssetManager(new \Joomla\CMS\WebAsset\WebAssetRegistry());
			$wa->registerAndUseStyle($m[1], $m[2]);
			$uri = $wa->getAsset('style', $m[1])->getUri();
			$this->assertStringStartsWith('/administrator/components/com_bfstop/tmpl/', $uri, $view);
			$this->assertStringEndsWith('/edit.css', $uri, $view);
		}
	}

	public function testEntriesOfTheEditFormsAreStoredInCanonicalForm()
	{
		$blockId = $this->saveNew(BlockModel::class,
			array('ipaddress' => '203.0.113.77/24', 'crdate' => '2026-01-02', 'duration' => '0'));
		$allowId = $this->saveNew(AllowModel::class, array('ipaddress' => '2001:DB8::ABCD', 'notes' => ''));
		$this->assertSame('203.0.113.0/24', $this->queryValue('SELECT ipaddress FROM #__bfstop_bannedip WHERE id='.$blockId));
		$this->assertSame('2001:db8::abcd', $this->queryValue('SELECT ipaddress FROM #__bfstop_allowlist WHERE id='.$allowId));
		$helper = new Repositories($this->logger);
		$this->assertTrue($helper->blocks()->isBlocked('203.0.113.200'));
		$this->assertTrue($helper->allowList()->contains('2001:db8::ABCD'));
	}

	public function testBlockDurationsAreShownAsText()
	{
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin', 'en-GB', true);
		$this->assertSame('unlimited', DurationHelper::toReadable(0));
		$this->assertSame('15 minutes', DurationHelper::toReadable('15'));
		$this->assertSame('1 day', DurationHelper::toReadable(1440));
		// the settings' week and 30 days, and what the progressive block
		// duration makes of the others, used to show as language keys
		$this->assertSame('7 days', DurationHelper::toReadable(10080));
		$this->assertSame('30 days', DurationHelper::toReadable(43200));
		$this->assertSame('16 hours', DurationHelper::toReadable(960));
		$this->assertSame('20 minutes', DurationHelper::toReadable(20));
		$this->assertSame('90 minutes', DurationHelper::toReadable(90));
		$xml = simplexml_load_file(BFSTOP_COMPONENT_ROOT.'/admin/forms/settings.xml');
		$options = $xml->xpath('//field[@name="blockDuration"]/option');
		$this->assertNotEmpty($options);
		foreach ($options as $option)
		{
			// the progressive block duration doubles it up to 2^6 times
			for ($multiplier = 1; $multiplier <= 64; $multiplier *= 2)
			{
				$text = DurationHelper::toReadable(((int) $option['value']) * $multiplier);
				$this->assertStringNotContainsString('COM_BFSTOP_', $text);
			}
		}
	}

	/**
	 * The block being edited, by the form of the backend: as an edit view
	 * loads it.
	 */
	private function blockForm($id)
	{
		if (!defined('JPATH_COMPONENT'))
		{
			define('JPATH_COMPONENT', JPATH_ADMINISTRATOR.'/components/com_bfstop');
		}
		\Joomla\CMS\Form\Form::addFormPath(BFSTOP_COMPONENT_ROOT.'/admin/forms');
		$model = $this->componentModel(BlockModel::class);
		$model->getState(); // populated now, so it doesn't overwrite the id
		$model->setState('block.id', $id);
		return $model->getForm();
	}

	public function testBlocksNeedADurationOfNoneOrMoreMinutesAndAStartTime()
	{
		foreach (array('-5', 'abc', '1.5', '') as $duration)
		{
			$model = $this->componentModel(BlockModel::class);
			$this->assertFalse($model->save(array('id' => '', 'ipaddress' => '203.0.113.81', 'crdate' => '',
				'duration' => $duration)), "duration '$duration'");
		}
		$model = $this->componentModel(BlockModel::class);
		$this->assertFalse($model->save(array('id' => '', 'ipaddress' => '203.0.113.81', 'crdate' => 'tomorrow',
			'duration' => '60')), 'no time');
		$this->assertSame(0, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_bannedip'));
		$this->assertGreaterThan(0, $this->saveNew(BlockModel::class,
			array('ipaddress' => '203.0.113.81', 'crdate' => '', 'duration' => '43200')));
		$this->assertSame(DurationHelper::toReadable(0), DurationHelper::toReadable(-5), 'an older entry of less than none is for ever');
	}

	public function testEditingABlockKeepsADurationTheListDoesNotName()
	{
		// the edit form's list only goes up to a day, but the settings offer a
		// week and the progressive block duration doubles it: without an
		// option for its value, the browser selected the first one -
		// unlimited - and saving the block, even unchanged, made it permanent
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin', 'en-GB', true);
		$listed = count(simplexml_load_file(BFSTOP_COMPONENT_ROOT.'/admin/forms/block.xml')
			->xpath('//field[@name="duration"]/option'));
		foreach (array(10080 => '7 days', 2880 => '2 days', 1440 => null, 0 => null) as $duration => $added)
		{
			$id = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.90',
				'crdate' => self::minutesAgo(0), 'duration' => $duration), 'id');
			$form = $this->blockForm($id);
			$this->assertSame((string) $duration, (string) $form->getValue('duration'));
			$options = array();
			foreach ($form->getXml()->xpath('//field[@name="duration"]/option') as $option)
			{
				$options[(string) $option['value']] = (string) $option;
			}
			$this->assertCount($listed + ($added === null ? 0 : 1), $options, (string) $duration);
			if ($added !== null)
			{
				$this->assertSame($added, $options[(string) $duration]);
			}
			$this->assertMatchesRegularExpression('#<option value="'.$duration.'" selected#', $form->getInput('duration'));
		}
	}

	public function testBlocksOfTheBackendStartWhenTheyAreAddedNotAtMidnight()
	{
		// the form only takes the day, which was stored as its midnight: a
		// block of an hour added in the afternoon had run out already, and
		// editing a block moved its start back to that midnight
		$today = date('Y-m-d');
		$this->assertSame($today, (string) $this->blockForm(0)->getValue('crdate'), 'a new block starts today');

		$before = time();
		$id = $this->saveNew(BlockModel::class, array('ipaddress' => '203.0.113.91', 'crdate' => $today, 'duration' => '60'));
		$start = strtotime($this->queryValue('SELECT crdate FROM #__bfstop_bannedip WHERE id='.$id));
		$this->assertGreaterThanOrEqual($before, $start);
		$this->assertLessThanOrEqual(time(), $start);
		$this->assertTrue((new Repositories($this->logger))->blocks()->isBlocked('203.0.113.91'));

		$id = $this->saveNew(BlockModel::class, array('ipaddress' => '203.0.113.92', 'crdate' => '', 'duration' => '60'));
		$this->assertGreaterThanOrEqual($before, strtotime($this->queryValue('SELECT crdate FROM #__bfstop_bannedip WHERE id='.$id)),
			'no day means now');

		$id = $this->saveNew(BlockModel::class, array('ipaddress' => '203.0.113.93', 'crdate' => '2026-01-02', 'duration' => '0'));
		$this->assertSame('2026-01-02 00:00:00', $this->queryValue('SELECT crdate FROM #__bfstop_bannedip WHERE id='.$id),
			'another day starts at its beginning');

		// editing: the form shows the day the block starts on, and gives it back
		$started = self::minutesAgo(30);
		$id = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.94', 'crdate' => $started, 'duration' => 60), 'id');
		$model = $this->componentModel(BlockModel::class);
		$model->getState();
		$this->assertTrue($model->save(array('id' => $id, 'ipaddress' => '203.0.113.94',
			'crdate' => substr($started, 0, 10), 'duration' => '120')), implode(', ', $model->getErrors()));
		$this->assertSame($started, $this->queryValue('SELECT crdate FROM #__bfstop_bannedip WHERE id='.$id));
		$this->assertSame('120', (string) $this->queryValue('SELECT duration FROM #__bfstop_bannedip WHERE id='.$id));
	}

	/**
	 * With blocking through .htaccess, the blocks of the list go into the
	 * file too, like those of the plugin - except where the web server
	 * mustn't turn the addresses away.
	 */
	public function testBlocksOfTheBlocklistGoIntoTheHtaccessFile()
	{
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin', 'en-GB', true);
		$dir = sys_get_temp_dir().'/bfstop-blocklist-'.bin2hex(random_bytes(4));
		mkdir($dir);
		$original = $this->getSettings();
		$htaccess = new HtaccessHelper($dir, $this->logger);
		$today = date('Y-m-d');
		try
		{
			$this->setSettings(json_encode(array('blockMode' => 'htaccess', 'htaccessPath' => $dir)));
			Factory::getApplication()->getMessageQueue(true);
			$id = $this->saveNew(BlockModel::class, array('ipaddress' => '203.0.113.95', 'crdate' => $today, 'duration' => '60'));
			$network = $this->saveNew(BlockModel::class, array('ipaddress' => '192.0.2.0/24', 'crdate' => $today, 'duration' => '0'));
			$this->assertSame(array('203.0.113.95', '192.0.2.0/24'), $htaccess->getDeniedIPs());

			// the web server knows nothing of the allow list
			$this->insert('#__bfstop_allowlist', array('ipaddress' => '198.51.100.7', 'notes' => ''));
			$this->saveNew(BlockModel::class, array('ipaddress' => '198.51.100.0/24', 'crdate' => $today, 'duration' => '60'));
			$this->assertSame(array('203.0.113.95', '192.0.2.0/24'), $htaccess->getDeniedIPs());
			$messages = array_map(function ($message) { return $message['message']; }, Factory::getApplication()->getMessageQueue(true));
			$this->assertContains(\Joomla\CMS\Language\Text::_('COM_BFSTOP_IPADDRESS_ALLOWED'), $messages);
			$this->assertTrue((new Repositories($this->logger))->blocks()->isBlocked('198.51.100.9'), 'blocked in the database');

			// edited: another address, a duration which is over
			$save = function ($id, array $data)
			{
				$model = $this->componentModel(BlockModel::class);
				$model->getState();
				$this->assertTrue($model->save(array('id' => $id) + $data), implode(', ', $model->getErrors()));
			};
			$save($id, array('ipaddress' => '203.0.113.96', 'crdate' => $today, 'duration' => '60'));
			$this->assertSame(array('192.0.2.0/24', '203.0.113.96'), $htaccess->getDeniedIPs());
			$save($network, array('ipaddress' => '192.0.2.0/24', 'crdate' => '2026-01-02', 'duration' => '60'));
			$this->assertSame(array('203.0.113.96'), $htaccess->getDeniedIPs());

			$this->setSettings(json_encode(array('blockMode' => 'full', 'htaccessPath' => $dir)));
			$this->saveNew(BlockModel::class, array('ipaddress' => '203.0.113.97', 'crdate' => $today, 'duration' => '60'));
			$this->assertSame(array('203.0.113.96'), $htaccess->getDeniedIPs(), 'only with blocking through .htaccess');
		}
		finally
		{
			$this->setSettings($original);
			@unlink($dir.'/.htaccess');
			@rmdir($dir);
		}
	}

	public function testFailedLoginListNamesTheOrigins()
	{
		// by the library's names, as the mails and the log have them
		$body = file_get_contents(BFSTOP_COMPONENT_ROOT.'/admin/tmpl/failedloginlist/default_body.php');
		$this->assertStringContainsString('Origin::name($item->origin)', $body);
		$this->assertSame('Frontend', \Codeling\Library\Bfstop\Origin::name(0));
		$this->assertSame('Backend', \Codeling\Library\Bfstop\Origin::name('1'));
		$this->assertSame('API', \Codeling\Library\Bfstop\Origin::name(3));
	}

	public function testIpInfoLinksAndRangesOfTheLists()
	{
		$this->assertSame('index.php?option=com_bfstop&view=ipinfo&ipaddress=2001%3Adb8%3A%3A%2F56',
			\Codeling\Component\Bfstop\Administrator\Helper\LinkHelper::getIpInfoLink('2001:db8::/56'));
		// an entry which is no network, typed into the table by hand, shows no range
		$this->assertSame(array('', ''), \Codeling\Component\Bfstop\Administrator\Helper\IpRangeHelper::cidrToRange('192.0.2.0/abc/1'));
		$this->assertSame(array('', ''), \Codeling\Component\Bfstop\Administrator\Helper\IpRangeHelper::cidrToRange('nonsense/24'));
	}

	public function testListOrderingIsAnIdentifierFromTheFilterFields()
	{
		$clause = fn ($column, $direction) => \Codeling\Component\Bfstop\Administrator\Helper\OrderingHelper::clause(
			$this->db, $column, $direction, array('a.id', 'a.ipaddress'), 'a.id', 'ASC');
		$this->assertSame($this->db->quoteName('a.ipaddress').' DESC', $clause('a.ipaddress', 'desc'));
		$this->assertSame($this->db->quoteName('a.id').' ASC', $clause('a.notes', 'DESC; DROP TABLE x'));
		$this->assertSame($this->db->quoteName('a.id').' ASC', $clause('(SELECT 1)', null));
		$this->assertSame($this->db->quoteName('a.id').' DESC', $clause(null, 'DESC'));
		// every list can still be sorted by every column it offers
		foreach (array(AllowlistModel::class, BlocklistModel::class, FailedloginlistModel::class, UsernamestatsModel::class) as $class)
		{
			$model = $this->componentModel($class);
			$model->getState(); // populate the state now, so it doesn't overwrite what is set here
			foreach ((new \ReflectionProperty($class, 'filter_fields'))->getValue($model) as $column)
			{
				foreach (array('ASC', 'DESC') as $direction)
				{
					$model->setState('list.ordering', $column);
					$model->setState('list.direction', $direction);
					$query = (new \ReflectionMethod($model, 'getListQuery'))->invoke($model);
					$this->db->setQuery($query);
					$this->assertIsArray($this->db->loadObjectList(), "$class $column $direction");
					$this->assertStringContainsString($this->db->quoteName($column).' '.$direction, (string) $query);
				}
			}
		}
	}

	public function testListsAreSortableByTheirColumnHeaders()
	{
		// a column a header sorts by which isn't among the model's filter
		// fields is replaced by the default ordering: the header does nothing
		$models = array('allowlist' => AllowlistModel::class, 'blocklist' => BlocklistModel::class,
			'failedloginlist' => FailedloginlistModel::class, 'htblocklist' => HtblocklistModel::class,
			'usernamestats' => UsernamestatsModel::class);
		foreach ($models as $view => $class)
		{
			$head = file_get_contents(BFSTOP_COMPONENT_ROOT.'/admin/tmpl/'.$view.'/default_head.php');
			preg_match_all("#'grid\.sort',\s*'\w+',\s*'([^']+)'#", $head, $m);
			$this->assertNotEmpty($m[1], $view);
			$filterFields = (new \ReflectionProperty($class, 'filter_fields'))->getValue($this->componentModel($class));
			foreach ($m[1] as $column)
			{
				$this->assertContains($column, $filterFields, "$view: column $column");
			}
		}
	}

	/**
	 * Runs $test with the given $live_site of the site, and puts it back.
	 */
	private function withLiveSite($liveSite, callable $test)
	{
		$app = Factory::getApplication();
		$original = $app->get('live_site', '');
		$app->set('live_site', $liveSite);
		try
		{
			return $test();
		}
		finally
		{
			$app->set('live_site', $original);
		}
	}

	public function testUnblockLinksNeedTheLiveSite()
	{
		// without $live_site, the link would have the host the attacker's
		// request named, see BlockPolicy::effectiveNotifyBlockedUser()
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
		$data = array('params' => array('enabledForOrigin' => array('1'), 'notifyBlockedUser' => '2'));
		$validate = function () use (&$data)
		{
			$model = $this->componentModel(SettingsModel::class);
			return array($model->validate(SettingsModel::settingsForm(), $data), $model->getErrors());
		};
		list($valid, $errors) = $this->withLiveSite('', $validate);
		$this->assertFalse($valid);
		$this->assertStringContainsString('$live_site', implode(' ', $errors));
		list($valid) = $this->withLiveSite('https://www.example.org', $validate);
		$this->assertIsArray($valid);
		$this->assertSame('2', $valid['params']['notifyBlockedUser']);
		// also links only for known addresses: others may share the address
		$data['params']['notifyBlockedUser'] = '1';
		list($valid) = $this->withLiveSite('', $validate);
		$this->assertFalse($valid, 'mode 1');
		$data['params']['notifyBlockedUser'] = '0';
		list($valid) = $this->withLiveSite('', $validate);
		$this->assertIsArray($valid, 'mode 0');
	}

	public function testTheRiskFloorMayNotBeAboveTheThreshold()
	{
		// a floor above the threshold would raise it for every client, see
		// BlockPolicy::effectiveBlockNumber()
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
		$validate = function ($blockNumber, $minBlockNumber)
		{
			$model = $this->componentModel(SettingsModel::class);
			$valid = $model->validate(SettingsModel::settingsForm(), array('params' => array('enabledForOrigin' => array('1'),
				'blockNumber' => (string) $blockNumber, 'riskMinBlockNumber' => (string) $minBlockNumber)));
			return array($valid, implode(' ', array_map('strval', $model->getErrors())));
		};
		list($valid, $errors) = $validate(5, 10);
		$this->assertFalse($valid);
		$this->assertStringContainsString('10', $errors);
		$this->assertStringNotContainsString('COM_BFSTOP_SETTINGS_RISK_MIN_BLOCK_NUMBER_ABOVE_BLOCK_NUMBER', $errors);
		list($valid) = $validate(5, 5);
		$this->assertIsArray($valid, 'the same number');
		list($valid) = $validate(10, 2);
		$this->assertIsArray($valid);
	}

	public function testBlockingThroughHtaccessIsRefusedOnNginx()
	{
		// nginx never reads the file: the mode would only pretend to block
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
		$software = $_SERVER['SERVER_SOFTWARE'] ?? null;
		$validate = function ($server, $mode)
		{
			$_SERVER['SERVER_SOFTWARE'] = $server;
			$model = $this->componentModel(SettingsModel::class);
			$valid = $model->validate(SettingsModel::settingsForm(), array('params' => array('enabledForOrigin' => array('1'),
				'blockMode' => $mode)));
			return array($valid, implode(' ', array_map('strval', $model->getErrors())));
		};
		try
		{
			list($valid, $errors) = $validate('nginx/1.25.4', 'htaccess');
			$this->assertFalse($valid);
			$this->assertStringContainsString('nginx', $errors);
			$this->assertStringNotContainsString('COM_BFSTOP_SETTINGS_HTACCESS_NEEDS_APACHE', $errors);
			list($valid) = $validate('nginx/1.25.4', 'full');
			$this->assertIsArray($valid, 'another mode');
			list($valid) = $validate('Apache/2.4.58 (Ubuntu)', 'htaccess');
			$this->assertIsArray($valid, 'Apache');
			list($valid) = $validate('LiteSpeed', 'htaccess');
			$this->assertIsArray($valid, 'LiteSpeed reads the file: only a warning');
		}
		finally
		{
			if ($software === null)
			{
				unset($_SERVER['SERVER_SOFTWARE']);
			}
			else
			{
				$_SERVER['SERVER_SOFTWARE'] = $software;
			}
		}
	}

	public function testSettingsPageChecksTheClientAddress()
	{
		// where the administrator's request came from, the forwarding headers
		// it carried and the address the plugin makes of it, for them to see
		// whether the proxy settings fit
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
		$view = \Codeling\Component\Bfstop\Administrator\View\Settings\HtmlView::class;
		$check = $view::addressCheck(array('REMOTE_ADDR' => '198.51.100.7',
			'HTTP_X_FORWARDED_FOR' => '203.0.113.5, <b>x</b>', 'HTTP_CLIENT_IP' => '', 'HTTP_HOST' => 'example.org'),
			'203.0.113.5');
		$this->assertStringContainsString('<code>198.51.100.7</code>', $check);
		$this->assertStringContainsString('<code>X-Forwarded-For</code>', $check);
		$this->assertStringContainsString('<code>203.0.113.5, &lt;b&gt;x&lt;/b&gt;</code>', $check, 'escaped');
		$this->assertStringNotContainsString('Client-Ip', $check, 'an empty header is no header');
		$this->assertStringContainsString('<strong><code>203.0.113.5</code></strong>', $check);
		$this->assertStringNotContainsString('COM_BFSTOP_SETTINGS_ADDRESS_CHECK', $check, 'translated');

		$check = $view::addressCheck(array('REMOTE_ADDR' => '198.51.100.7', 'HTTP_FORWARDED' => str_repeat('a', 500)),
			'198.51.100.7');
		$this->assertStringContainsString('<code>Forwarded</code>', $check);
		$this->assertStringContainsString(str_repeat('a', 200).'…', $check, 'shortened');
		$this->assertStringNotContainsString(str_repeat('a', 201), $check);

		$check = $view::addressCheck(array('REMOTE_ADDR' => '198.51.100.7'), '198.51.100.7');
		$this->assertStringContainsString(\Joomla\CMS\Language\Text::_('COM_BFSTOP_SETTINGS_ADDRESS_CHECK_NO_HEADER'), $check);
	}

	public function testSettingsPageProposesTheLiveSite()
	{
		Factory::getApplication()->getLanguage()->load('com_bfstop', BFSTOP_COMPONENT_ROOT.'/admin');
		$note = \Codeling\Component\Bfstop\Administrator\View\Settings\HtmlView::liveSiteNote();
		$root = rtrim(\Joomla\CMS\Uri\Uri::root(), '/');
		$this->assertStringContainsString('<code>public $live_site = &#039;'.htmlspecialchars($root, ENT_QUOTES, 'UTF-8').'&#039;;</code>', $note);
	}

	public function testWarnsIfUnblockLinksLackTheLiveSite()
	{
		$original = $this->getSettings();
		$app = Factory::getApplication();
		$warnings = function ($mode, $liveSite) use ($app)
		{
			$this->setSettings(json_encode(array('notifyBlockedUser' => $mode)));
			return $this->withLiveSite($liveSite, function () use ($app)
			{
				$app->getMessageQueue(true);
				$controller = new DisplayController(array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop'),
					self::componentFactory(), $app, $app->getInput());
				$controller->warnIfUnblockLinksNeedLiveSite();
				return count($app->getMessageQueue(true));
			});
		};
		try
		{
			$this->assertSame(1, $warnings(2, ''));
			$this->assertSame(0, $warnings(2, 'https://www.example.org'));
			$this->assertSame(1, $warnings(1, ''));
			$this->assertSame(0, $warnings(1, 'https://www.example.org'));
			$this->assertSame(0, $warnings(0, ''));
		}
		finally
		{
			$this->setSettings($original);
		}
	}

	/**
	 * A user who has exactly the given permissions in com_bfstop.
	 */
	private static function userWith(array $actions)
	{
		return new class ($actions) extends \Joomla\CMS\User\User
		{
			private $actions;

			public function __construct(array $actions)
			{
				parent::__construct();
				$this->actions = $actions;
			}

			public function authorise($action, $assetname = null)
			{
				return $assetname === 'com_bfstop' && in_array($action, $this->actions, true);
			}
		};
	}

	public function testTheLogSortsByTheSeverityOfThePriority()
	{
		$files = \Codeling\Library\Bfstop\Helper\LoggerHelper::getLogFiles();
		$kept = array_map(fn ($file) => is_file($file) ? file_get_contents($file) : null, $files);
		file_put_contents($files[0], "#<?php die('Forbidden.'); ?>\n".
			"2026-01-01T00:00:01+00:00 INFO first info\n2026-01-01T00:00:02+00:00 ERROR an error\n".
			"2026-01-01T00:00:03+00:00 WARNING a warning\n2026-01-01T00:00:04+00:00 DEBUG some debug\n".
			"2026-01-01T00:00:05+00:00 INFO second info\n");
		@unlink($files[1]);
		try
		{
			$messages = function ($direction)
			{
				$model = $this->componentModel(\Codeling\Component\Bfstop\Administrator\Model\LogModel::class);
				$model->getState();
				$model->setState('list.ordering', 'priority');
				$model->setState('list.direction', $direction);
				$model->setState('list.start', 0);
				$model->setState('list.limit', 0);
				return array_map(fn ($entry) => $entry->message, $model->getItems());
			};
			// not alphabetically (DEBUG, ERROR, INFO, WARNING)
			$this->assertSame(array('an error', 'a warning', 'first info', 'second info', 'some debug'), $messages('ASC'));
			$this->assertSame(array('some debug', 'first info', 'second info', 'a warning', 'an error'), $messages('DESC'));
		}
		finally
		{
			foreach ($files as $i => $file)
			{
				$kept[$i] === null ? @unlink($file) : file_put_contents($file, $kept[$i]);
			}
		}
	}

	public function testOnlyWhoMayReadTheLogMayClearIt()
	{
		// the log view needs core.admin: who may only delete entries of the
		// lists must not be able to erase the log
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		$input = $app->getInput();
		$input->post->set(\Joomla\CMS\Session\Session::getFormToken(), '1');
		$logFile = \Codeling\Library\Bfstop\Helper\LoggerHelper::getLogFiles()[0];
		$clear = function (array $actions) use ($app, $input, $logFile)
		{
			file_put_contents($logFile, "#<?php die('Forbidden.'); ?>\n2026-01-01T00:00:00+00:00 INFO an entry\n");
			$app->loadIdentity(self::userWith($actions));
			$controller = new \Codeling\Component\Bfstop\Administrator\Controller\LogController(
				array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop'), self::componentFactory(), $app, $input);
			$controller->clear();
			clearstatcache();
			return !(is_file($logFile) && str_contains((string) file_get_contents($logFile), 'an entry'));
		};
		try
		{
			$this->assertFalse($clear(array('core.manage', 'core.delete')), 'core.delete alone');
			$this->assertFalse($clear(array('core.manage', 'core.admin')), 'core.admin alone');
			$this->assertTrue($clear(array('core.manage', 'core.admin', 'core.delete')));
		}
		finally
		{
			$app->loadIdentity($original);
			@unlink($logFile);
		}
	}

	public function testListControllersOfferOnlyTheirOwnTasks()
	{
		// AdminController's tasks call methods a list model hasn't got: an
		// error page for "task=allowlist.publish" and the like
		$app = Factory::getApplication();
		$own = array('Allowlist' => 'remove', 'Blocklist' => 'unblock', 'Failedloginlist' => 'purge',
			'Htblocklist' => 'unblock', 'Usernamestats' => 'purge');
		foreach ($own as $name => $task)
		{
			$class = '\\Codeling\\Component\\Bfstop\\Administrator\\Controller\\'.$name.'Controller';
			$controller = new $class(array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop', 'option' => 'com_bfstop'),
				self::componentFactory(), $app, $app->getInput());
			$tasks = array_map('strtolower', $controller->getTasks());
			$this->assertContains(strtolower($task), $tasks, $name);
			foreach (array('publish', 'unpublish', 'delete', 'checkin', 'saveorder', 'reorder', 'archive', 'trash') as $inherited)
			{
				$this->assertNotContains($inherited, $tasks, "$name: $inherited");
			}
		}
	}

	public function testChangingTheAllowListNeedsTheAdminPermission()
	{
		// an entry exempts addresses from all protection: like the settings,
		// it needs core.admin, not only core.create / core.edit
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		$controller = new \Codeling\Component\Bfstop\Administrator\Controller\AllowController(
			array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop', 'option' => 'com_bfstop'),
			self::componentFactory(), $app, $app->getInput());
		$allowAdd = new \ReflectionMethod($controller, 'allowAdd');
		$allowEdit = new \ReflectionMethod($controller, 'allowEdit');
		try
		{
			$app->loadIdentity(self::userWith(array('core.manage', 'core.create', 'core.edit')));
			$this->assertFalse($allowAdd->invoke($controller, array()));
			$this->assertFalse($allowEdit->invoke($controller, array('id' => 1), 'id'));
			$app->loadIdentity(self::userWith(array('core.manage', 'core.admin')));
			$this->assertFalse($allowAdd->invoke($controller, array()), 'core.create is still needed');
			$app->loadIdentity(self::userWith(array('core.manage', 'core.admin', 'core.create', 'core.edit')));
			$this->assertTrue($allowAdd->invoke($controller, array()));
			$this->assertTrue($allowEdit->invoke($controller, array('id' => 1), 'id'));
		}
		finally
		{
			$app->loadIdentity($original);
		}
	}

	/**
	 * Saves the backend's ".htaccess block" form with $ipaddress, as a user
	 * with $actions; returns the addresses in the file afterwards.
	 */
	private function saveHtaccessBlock($dir, $ipaddress, array $actions)
	{
		// where the backend's forms are, as in a request of the backend
		if (!defined('JPATH_COMPONENT'))
		{
			define('JPATH_COMPONENT', JPATH_ADMINISTRATOR.'/components/com_bfstop');
		}
		\Joomla\CMS\Form\Form::addFormPath(BFSTOP_COMPONENT_ROOT.'/admin/forms');
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		$input = $app->getInput();
		$input->post->set(\Joomla\CMS\Session\Session::getFormToken(), '1');
		$input->post->set('jform', array('ipaddress' => $ipaddress));
		try
		{
			$app->loadIdentity(self::userWith($actions));
			// the tests run in the site application: the backend's controller
			// would look for the site's models
			$controller = new class(array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop', 'option' => 'com_bfstop'),
				self::componentFactory(), $app, $input)
				extends \Codeling\Component\Bfstop\Administrator\Controller\HtblockController
			{
				public function getModel($name = '', $prefix = '', $config = array())
				{
					return parent::getModel($name, $prefix ?: 'Administrator', $config);
				}
			};
			$controller->save();
			$app->getMessageQueue(true);
			return (new HtaccessHelper($dir, null))->getDeniedIPs();
		}
		finally
		{
			$app->loadIdentity($original);
			$input->post->set('jform', null);
		}
	}

	public function testHtaccessBlockFormRefusesNetworksWithAllowedAddresses()
	{
		// the web server knows nothing of the allow list: a network in the
		// .htaccess file would turn away the allowed addresses in it
		$dir = sys_get_temp_dir().'/bfstop-htblock-'.getmypid();
		mkdir($dir);
		$original = $this->getSettings();
		$actions = array('core.manage', 'core.create', 'core.admin');
		try
		{
			$this->setSettings(json_encode(array('blockMode' => 'htaccess', 'htaccessPath' => $dir)));
			$this->insert('#__bfstop_allowlist', array('ipaddress' => '203.0.113.7', 'notes' => ''));
			$this->insert('#__bfstop_allowlist', array('ipaddress' => '198.51.100.0/24', 'notes' => ''));
			$this->assertSame(array(), $this->saveHtaccessBlock($dir, '203.0.113.0/24', $actions), 'contains an allowed address');
			$this->assertSame(array(), $this->saveHtaccessBlock($dir, '198.51.100.9', $actions), 'in an allowed network');
			$this->assertSame(array('192.0.2.0/24'), $this->saveHtaccessBlock($dir, '192.0.2.0/24', $actions));
		}
		finally
		{
			$this->setSettings($original);
			@unlink($dir.'/.htaccess');
			@rmdir($dir);
		}
	}

	public function testHtaccessBlocksNeedTheAdminPermission()
	{
		// an entry is part of the web server's configuration: nobody in it
		// can lift it from within the site
		$dir = sys_get_temp_dir().'/bfstop-htblock-admin-'.getmypid();
		mkdir($dir);
		$original = $this->getSettings();
		try
		{
			$this->setSettings(json_encode(array('blockMode' => 'htaccess', 'htaccessPath' => $dir)));
			$this->assertSame(array(), $this->saveHtaccessBlock($dir, '192.0.2.0/24', array('core.manage', 'core.create')));
			$this->assertSame(array(), $this->saveHtaccessBlock($dir, '192.0.2.0/24', array('core.manage', 'core.admin')),
				'core.create is still needed');
			$this->assertSame(array('192.0.2.0/24'),
				$this->saveHtaccessBlock($dir, '192.0.2.0/24', array('core.manage', 'core.create', 'core.admin')));
			// in the spelling of the block list, which the entries are compared with
			$this->assertSame(array('192.0.2.0/24', '2001:db8::1'),
				$this->saveHtaccessBlock($dir, '2001:DB8:0::1', array('core.manage', 'core.create', 'core.admin')));
			// the toolbars offer "Save" and "New" by the same rule
			$mayAdd = \Codeling\Component\Bfstop\Administrator\Controller\HtblockController::class.'::mayAdd';
			$this->assertFalse($mayAdd(self::userWith(array('core.manage', 'core.create'))));
			$this->assertFalse($mayAdd(self::userWith(array('core.manage', 'core.admin'))));
			$this->assertTrue($mayAdd(self::userWith(array('core.manage', 'core.create', 'core.admin'))));
			$this->assertFalse($mayAdd(null));
		}
		finally
		{
			$this->setSettings($original);
			@unlink($dir.'/.htaccess');
			@rmdir($dir);
		}
	}

	/**
	 * Runs the task "unblock" of the .htaccess list for $entries as a user
	 * with $actions; the entries of the file in $dir afterwards.
	 */
	private function removeHtaccessBlocks($dir, array $entries, array $actions)
	{
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		$input = $app->getInput();
		$input->post->set(\Joomla\CMS\Session\Session::getFormToken(), '1');
		$input->post->set('cid', $entries);
		try
		{
			$app->loadIdentity(self::userWith($actions));
			// the tests run in the site application: the backend's controller
			// would look for the site's models
			$controller = new class(array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop', 'option' => 'com_bfstop'),
				self::componentFactory(), $app, $input)
				extends \Codeling\Component\Bfstop\Administrator\Controller\HtblocklistController
			{
				public function getModel($name = 'htblocklist', $prefix = '', $config = array())
				{
					return parent::getModel($name, $prefix ?: 'Administrator', $config);
				}
			};
			$controller->unblock();
			$app->getMessageQueue(true);
			return (new HtaccessHelper($dir, null))->getDeniedIPs();
		}
		finally
		{
			$app->loadIdentity($original);
			$input->post->set('cid', null);
		}
	}

	public function testRemovingHtaccessBlocksNeedsTheAdminPermission()
	{
		// taking an entry out of the web server's configuration needs what
		// adding one needs: core.admin, here as well as core.delete
		$dir = sys_get_temp_dir().'/bfstop-htunblock-admin-'.getmypid();
		mkdir($dir);
		$original = $this->getSettings();
		try
		{
			$this->setSettings(json_encode(array('blockMode' => 'htaccess', 'htaccessPath' => $dir)));
			$this->assertTrue((new HtaccessHelper($dir, null))->denyIP('192.0.2.0/24'));
			$this->assertSame(array('192.0.2.0/24'),
				$this->removeHtaccessBlocks($dir, array('192.0.2.0/24'), array('core.manage', 'core.delete')));
			$this->assertSame(array('192.0.2.0/24'),
				$this->removeHtaccessBlocks($dir, array('192.0.2.0/24'), array('core.manage', 'core.admin')),
				'core.delete is still needed');
			$this->assertSame(array(),
				$this->removeHtaccessBlocks($dir, array('192.0.2.0/24'), array('core.manage', 'core.delete', 'core.admin')));
			// the toolbar offers "Unblock" by the same rule
			$mayRemove = \Codeling\Component\Bfstop\Administrator\Controller\HtblocklistController::class.'::mayRemove';
			$this->assertFalse($mayRemove(self::userWith(array('core.manage', 'core.delete'))));
			$this->assertFalse($mayRemove(self::userWith(array('core.manage', 'core.admin'))));
			$this->assertTrue($mayRemove(self::userWith(array('core.manage', 'core.delete', 'core.admin'))));
			$this->assertFalse($mayRemove(null));
		}
		finally
		{
			$this->setSettings($original);
			@unlink($dir.'/.htaccess');
			@rmdir($dir);
		}
	}

	public function testWideNetworkBlocksNeedTheAdminPermission()
	{
		$controller = new \Codeling\Component\Bfstop\Administrator\Controller\BlockController(
			array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop', 'option' => 'com_bfstop'),
			self::componentFactory(), Factory::getApplication(), Factory::getApplication()->getInput());
		$allowSave = new \ReflectionMethod($controller, 'allowSave');
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		try
		{
			$app->loadIdentity(self::userWith(array('core.manage', 'core.create')));
			foreach (array('203.0.113.5', '203.0.113.0/24', '2001:db8:1::/48', '2001:db8:1:2::/64', '') as $address)
			{
				$this->assertTrue($allowSave->invoke($controller, array('ipaddress' => $address), 'id'), $address);
			}
			foreach (array('203.0.0.0/16', '203.0.112.0/23', '2001:db8::/32', '2001:DB8::/47') as $address)
			{
				$this->assertFalse($allowSave->invoke($controller, array('ipaddress' => $address), 'id'), $address);
			}
			$app->loadIdentity(self::userWith(array('core.manage', 'core.create', 'core.admin')));
			$this->assertTrue($allowSave->invoke($controller, array('ipaddress' => '203.0.0.0/16'), 'id'));
		}
		finally
		{
			$app->loadIdentity($original);
		}
	}

	public function testBlockedMessageIsFilteredAsHtml()
	{
		// the plugin shows it as HTML to every blocked visitor
		$model = $this->componentModel(SettingsModel::class);
		$valid = $model->validate(SettingsModel::settingsForm(), array('params' => array('enabledForOrigin' => array('1'),
			'blockedMessage' => '<b>Blocked</b><script>alert(1)</script><img src=x onerror=alert(2)>')));
		$this->assertIsArray($valid, implode(', ', $model->getErrors()));
		$this->assertStringContainsString('<b>Blocked</b>', $valid['params']['blockedMessage']);
		$this->assertStringNotContainsString('<script', $valid['params']['blockedMessage']);
		$this->assertStringNotContainsString('onerror', $valid['params']['blockedMessage']);
	}

	public function testTrustedProxiesMustBeAddressesOrNetworks()
	{
		// whatever else is typed would be dropped silently by the plugin; a
		// huge network would let anybody in it name any client address
		$valid = function ($proxies)
		{
			$model = $this->componentModel(SettingsModel::class);
			return is_array($model->validate(SettingsModel::settingsForm(), array('params' => array('enabledForOrigin' => array('1'),
				'useProxy' => '1', 'proxyIpAddress' => $proxies))));
		};
		foreach (array('', '192.0.2.1', '192.0.2.1, 198.51.100.0/24', "104.16.0.0/13\n2400:cb00::/32; 2a06:98c0::/29",
			'10.0.0.0/8', '2001:db8::/16') as $proxies)
		{
			$this->assertTrue($valid($proxies), $proxies);
		}
		foreach (array('proxy.example.org', '192.0.2.1, nonsense', '192.0.2.0/33', '0.0.0.0/0', '10.0.0.0/7', '::/0',
			'2001:db8::/15') as $proxies)
		{
			$this->assertFalse($valid($proxies), $proxies);
		}
		Factory::getApplication()->getMessageQueue(true);
	}

	public function testProxyListRule()
	{
		$test = fn ($value) => $this->formRuleResult('Proxylist', $value);
		foreach (array('', '10.0.0.1', '10.0.0.1, 10.0.0.2', "192.0.2.0/24;2001:db8::1\n2001:db8:1::/48",
			'10.0.0.0/8', '2400:cb00::/32', '2a06:98c0::/29', '2001:DB8::1') as $list)
		{
			$this->assertTrue($test($list), $list);
		}
		// what the plugin would ignore - and then take the proxy for the client
		foreach (array('10.0.0', '10.0.0.1/33', '10.0.0.1/', '10.0.0.1/8/8', 'proxy.example.org', '10.0.0.1 - 10.0.0.9',
			'10.0.0.1, x', '2001:db8::/129', '10.0.0.1/1e1') as $list)
		{
			$this->assertInstanceOf(\UnexpectedValueException::class, $test($list), $list);
		}
		// trusting everybody lets every visitor name the address they are counted by
		foreach (array('0.0.0.0/0', '::/0', '128.0.0.0/1', '10.0.0.0/7', '2000::/3', '2001:db8::/15') as $list)
		{
			$this->assertInstanceOf(\UnexpectedValueException::class, $test($list), $list);
		}
		$message = $test('<img src=x onerror=alert(1)>')->getMessage();
		$this->assertStringNotContainsString('<img', $message, 'Joomla shows the message as HTML');
		$this->assertStringContainsString('&lt;img', $message);
		// and the settings form uses it
		$field = SettingsModel::settingsForm()->getFieldXml('proxyIpAddress', 'params');
		$this->assertSame('proxylist', (string) $field['validate']);
	}

	public function testUnblockingLiftsOnlyBlocksWhichExist()
	{
		$id = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.80',
			'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		// block ids are handed out in order: entries for the ids to come would
		// lift the next blocks before they are made
		$this->assertTrue((new Repositories($this->logger))->blocks()->lift(array($id, $id + 1, $id + 2, 0, -1, 'x'),
			BlockRepository::LiftedByAdministrator));
		$this->assertSame(array((string) $id),
			array_map('strval', $this->db->setQuery('SELECT block_id FROM #__bfstop_unblock')->loadColumn()));
		$next = $this->insert('#__bfstop_bannedip', array('ipaddress' => '203.0.113.81',
			'crdate' => self::minutesAgo(0), 'duration' => 60), 'id');
		$this->assertSame(0, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_unblock WHERE block_id='.$next));
		$this->assertTrue((new Repositories($this->logger))->blocks()->isBlocked('203.0.113.81'));
	}

	public function testSettingsCheckOutNoExtension()
	{
		// the settings are a row of Joomla's extensions table: the tasks the
		// controller inherits must not lock rows of it for editing - neither
		// the component's nor, by the id a request names, anybody else's
		$app = Factory::getApplication();
		$original = $app->getIdentity();
		$input = $app->getInput();
		$other = (int) $this->queryValue("SELECT extension_id FROM #__extensions WHERE element='com_content'");
		$settings = (int) $this->queryValue("SELECT extension_id FROM #__extensions WHERE type='component' AND element='com_bfstop'");
		$plugin = (int) $this->queryValue("SELECT extension_id FROM #__extensions WHERE type='plugin' AND folder='system' AND element='bfstop'");
		$this->assertGreaterThan(0, $other);
		$checkedOut = fn ($id) => (int) $this->queryValue('SELECT checked_out FROM #__extensions WHERE extension_id='.$id);
		$controller = new \Codeling\Component\Bfstop\Administrator\Controller\SettingsController(
			array('base_path' => JPATH_ADMINISTRATOR.'/components/com_bfstop', 'option' => 'com_bfstop'),
			self::componentFactory(), $app, $input);
		$allowAdd = new \ReflectionMethod($controller, 'allowAdd');
		$allowEdit = new \ReflectionMethod($controller, 'allowEdit');
		$user = function (array $actions)
		{
			$user = self::userWith($actions);
			$user->id = 4242;
			$user->guest = 0;
			return $user;
		};
		try
		{
			$input->set('extension_id', $other);
			foreach (array(array('core.manage', 'core.edit', 'core.create'), array('core.manage', 'core.admin')) as $actions)
			{
				$app->loadIdentity($user($actions));
				$isAdmin = in_array('core.admin', $actions, true);
				$controller->edit();
				$this->assertSame(0, $checkedOut($other), 'settings.edit checked out another extension');
				$this->assertSame(0, $checkedOut($settings));
				$this->assertSame($isAdmin, $allowEdit->invoke($controller, array('extension_id' => $other), 'extension_id'));
				$this->assertSame($isAdmin, $allowAdd->invoke($controller, array()));
			}
			$model = $this->componentModel(SettingsModel::class);
			$this->assertTrue($model->checkout($other));
			$this->assertTrue($model->checkout($settings));
			$this->assertSame(0, $checkedOut($other));
			$this->assertSame(0, $checkedOut($settings), 'what "Save" does after saving');
			// the component, and the plugin left checked out by a version
			// whose settings were its params, are released
			$this->db->setQuery('UPDATE #__extensions SET checked_out=4242 WHERE extension_id IN ('.$settings.','.$plugin.','.$other.')')->execute();
			$this->assertTrue($model->checkin($other));
			$this->assertSame(0, $checkedOut($settings));
			$this->assertSame(0, $checkedOut($plugin));
			$this->assertSame(4242, $checkedOut($other), 'only ever the component and the plugin');
		}
		finally
		{
			$input->set('extension_id', null);
			$app->loadIdentity($original);
			$this->db->setQuery('UPDATE #__extensions SET checked_out=0, checked_out_time=NULL WHERE extension_id IN ('.$settings.','.$plugin.','.$other.')')->execute();
		}
	}

	/**
	 * The settings are the component's params, so its permissions are part
	 * of the settings page: Joomla's "Options" page (com_config) would store
	 * the params with only its own fields, and wipe the settings. The
	 * component has no config.xml for that page any more.
	 */
	public function testPermissionsAreSavedWithTheSettingsNotByTheOptionsPage()
	{
		$this->assertFileDoesNotExist(BFSTOP_COMPONENT_ROOT.'/admin/config.xml');
		$this->assertStringNotContainsString('config.xml', file_get_contents(BFSTOP_COMPONENT_ROOT.'/bfstop.xml'));
		$fields = simplexml_load_file(BFSTOP_COMPONENT_ROOT.'/admin/forms/settings.xml')->xpath('/form/fieldset/field[@name="rules"]');
		$this->assertCount(1, $fields, 'the permissions are a field of the settings form, outside its params');
		$this->assertSame('com_bfstop', (string) $fields[0]['component']);

		$app = Factory::getApplication();
		$identity = $app->getIdentity();
		$original = $this->getSettings();
		$rules = $this->queryValue("SELECT rules FROM #__assets WHERE name='com_bfstop'");
		$this->assertNotNull($rules, 'the component has an asset');
		$plugin = $this->queryValue("SELECT params FROM #__extensions WHERE type='plugin' AND folder='system' AND element='bfstop'");
		try
		{
			$app->loadIdentity(self::userWith(array('core.manage', 'core.admin')));
			$model = $this->componentModel(SettingsModel::class);
			$this->assertTrue($model->save(array('params' => array('blockNumber' => '12', 'logLevel' => 8),
				'rules' => array('core.delete' => array('6' => '0')))), implode(', ', $model->getErrors()));
			$this->assertSame(array('6' => 0), json_decode($this->queryValue("SELECT rules FROM #__assets WHERE name='com_bfstop'"),
				true)['core.delete'] ?? null);
			$saved = json_decode($this->getSettings(), true);
			$this->assertSame('12', $saved['blockNumber'], 'the settings are the component\'s params');
			$this->assertArrayNotHasKey('rules', $saved);
			$this->assertSame($plugin, $this->queryValue(
				"SELECT params FROM #__extensions WHERE type='plugin' AND folder='system' AND element='bfstop'"),
				'the plugin has no settings');

			// who may not change the permissions changes none of them
			$app->loadIdentity(self::userWith(array('core.manage')));
			$model = $this->componentModel(SettingsModel::class);
			$this->assertFalse($model->save(array('params' => array('blockNumber' => '13'),
				'rules' => array('core.delete' => array('6' => '1')))));
			$this->assertSame(array('6' => 0), json_decode($this->queryValue("SELECT rules FROM #__assets WHERE name='com_bfstop'"),
				true)['core.delete'] ?? null);
			$this->assertSame('12', json_decode($this->getSettings(), true)['blockNumber']);
		}
		finally
		{
			$app->loadIdentity($identity);
			$this->db->setQuery('UPDATE #__assets SET rules='.$this->db->quote($rules)." WHERE name='com_bfstop'")->execute();
			$this->setSettings($original);
		}
	}

	/** The library's Settings are the component's params, read without a query. */
	public function testSettingsAreTheComponentsParams()
	{
		$original = $this->getSettings();
		try
		{
			$this->setSettings(json_encode(array('blockNumber' => 21)));
			$this->assertSame(21, \Codeling\Library\Bfstop\Settings::stored()->get('blockNumber'));
			$this->assertSame(21, \Codeling\Component\Bfstop\Administrator\Helper\ParamHelper::get('blockNumber'));
			// not stored: the default of Settings::Defaults
			$this->assertSame(\Codeling\Library\Bfstop\Settings::Defaults['maxBlocksBefore'],
				\Codeling\Component\Bfstop\Administrator\Helper\ParamHelper::get('maxBlocksBefore'));
			// a copy: changing it changes nothing stored
			\Codeling\Library\Bfstop\Settings::stored()->set('blockNumber', 99);
			$this->assertSame(21, \Codeling\Library\Bfstop\Settings::stored()->get('blockNumber'));
		}
		finally
		{
			$this->setSettings($original);
		}
	}
}
