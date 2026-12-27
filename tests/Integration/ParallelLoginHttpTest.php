<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Integration;

/**
 * Logins with a wrong password sent all at once: no more of them may get
 * their password checked than attempts are allowed (see LoginTurn::await()).
 */
class ParallelLoginHttpTest extends HttpLoginTestCase
{
	public function testNoMoreLoginsAreCheckedAtOnceThanAttemptsAreAllowed()
	{
		$responses = $this->wrongLoginsAtOnce();

		$this->assertSame(self::Allowed, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_failedlogin'),
			'every failed login recorded is a password which was checked');
		$this->assertSame(1, (int) $this->queryValue('SELECT COUNT(*) FROM #__bfstop_bannedip'));
		// back to the login form for those which were checked, the block page
		// for the others
		$this->assertSame(array(303 => self::Allowed, 403 => self::Logins - self::Allowed),
			$this->statusCounts($responses));
	}
}
