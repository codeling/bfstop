<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Integration;

use Codeling\Plugin\System\Bfstop\Service\Responder;
use Joomla\CMS\Application\CMSApplicationInterface;
use Joomla\CMS\Factory;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Log\Log;
use Joomla\CMS\Router\Route;
use Joomla\Registry\Registry;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * What a client whose login failed is told about the attempts it has left,
 * see Responder. The refusals of blocked clients: RefusalHttpTest.
 */
class ResponderTest extends IntegrationTestCase
{
	/** the messages shown, as array(type, message) */
	private $shown;

	protected function setUp(): void
	{
		parent::setUp();
		Factory::getApplication()->getLanguage()->load('plg_system_bfstop', BFSTOP_PLUGIN_ROOT, 'en-GB', true);
		$this->shown = array();
	}

	private function responder(array $params, string $client = 'site'): Responder
	{
		$app = $this->createStub(CMSApplicationInterface::class);
		$app->method('isClient')->willReturnCallback(fn ($name) => $name === $client);
		$app->method('enqueueMessage')->willReturnCallback(function ($message, $type = 'message')
		{
			$this->shown[] = array($type, $message);
		});
		return new Responder($app, new Registry($params), $this->logger);
	}

	private static function attemptsLeft($number)
	{
		return array('warning', Text::sprintf('PLG_SYSTEM_BFSTOP_X_ATTEMPTS_LEFT', $number));
	}

	private static function resetRecommended()
	{
		return array('warning', Text::sprintf('PLG_SYSTEM_BFSTOP_PASSWORD_RESET_RECOMMENDED',
			Route::link('site', 'index.php?option=com_users&view=reset')));
	}

	public static function whetherToTell(): array
	{
		return array(
			'nothing asked for' => array('site', array('notifyUsePasswordReminder' => 0), false),
			'the defaults' => array('site', array(), true),
			'attempts left' => array('site', array('notifyRemainingAttempts' => 1, 'notifyUsePasswordReminder' => 0), true),
			'reminder always' => array('site', array('notifyUsePasswordReminder' => -1), true),
			'reminder for the last two' => array('site', array('notifyUsePasswordReminder' => 2), true),
			'in the backend' => array('administrator', array('notifyRemainingAttempts' => 1), true),
			'an API client sees no messages' => array('api',
				array('notifyRemainingAttempts' => 1, 'notifyUsePasswordReminder' => -1), false),
		);
	}

	#[DataProvider('whetherToTell')]
	public function testWhetherTheClientIsTold(string $client, array $params, bool $expected)
	{
		$this->assertSame($expected, $this->responder($params, $client)->showsRemainingAttempts());
	}

	public function testTheAttemptsLeftAndTheReminderForTheLastOnes()
	{
		$responder = $this->responder(array('notifyRemainingAttempts' => 1, 'notifyUsePasswordReminder' => 2));
		$this->assertStringNotContainsString('PLG_SYSTEM_BFSTOP', self::attemptsLeft(3)[1].self::resetRecommended()[1],
			'the messages are translated');

		$responder->showRemainingAttempts(3);
		$this->assertSame(array(self::attemptsLeft(3)), $this->shown);

		$this->shown = array();
		$responder->showRemainingAttempts(2);
		$this->assertSame(array(self::attemptsLeft(2), self::resetRecommended()), $this->shown);

		// none left: the block follows, there is nothing to count
		$this->shown = array();
		$responder->showRemainingAttempts(0);
		$this->assertSame(array(self::resetRecommended()), $this->shown);
	}

	public function testTheReminderAloneAndAlways()
	{
		$this->responder(array('notifyUsePasswordReminder' => -1))->showRemainingAttempts(9);

		$this->assertSame(array(self::resetRecommended()), $this->shown);
	}

	public function testNoReminderAfterAWrongSecondFactor()
	{
		$this->responder(array('notifyRemainingAttempts' => 1, 'notifyUsePasswordReminder' => -1))
			->showRemainingAttempts(1, false);

		$this->assertSame(array(self::attemptsLeft(1)), $this->shown);
	}

	public function testLessThanNoAttemptsLeftIsAnError()
	{
		$this->responder(array('notifyRemainingAttempts' => 1, 'notifyUsePasswordReminder' => -1))
			->showRemainingAttempts(-1);

		$this->assertSame(array(), $this->shown);
		$this->assertTrue($this->logger->hasMessage(Log::ERROR, 'below zero'));
		// that one is expected (see tearDown())
		$this->logger->errors = array();
	}
}
