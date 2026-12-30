<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/

namespace Codeling\Bfstop\Tests\Unit;

use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__).'/ci/php-releases.php';

class PhpReleasesTest extends TestCase
{
	private const Today = '2026-12-30';

	private static function release(string $cycle, $eol, string $released = '2020-01-01'): array
	{
		return array('cycle' => $cycle, 'releaseDate' => $released, 'eol' => $eol);
	}

	private static function titles(array $tested, array $releases, string $today = self::Today): array
	{
		return array_column(phpIssues($tested, $releases, $today), 'title');
	}

	public function testReadsTheVersionsOfTheMatrixAndTheUnitTests(): void
	{
		$matrix = json_encode(array('include' => array(array('php' => '8.4'), array('php' => '8.2'))));
		$workflow = "    matrix:\n        php: ['8.2', '8.5']\n    steps:\n          php-version: \${{ matrix.php }}\n";
		$this->assertSame(array('8.2', '8.4', '8.5'), testedPhpVersions($matrix, $workflow));
	}

	public function testTheFilesOfTheRepositoryAreUnderstood(): void
	{
		$versions = testedPhpVersions(file_get_contents(dirname(__DIR__).'/ci/matrix.json'),
			file_get_contents(dirname(__DIR__, 2).'/.github/workflows/ci.yml'));
		$this->assertContains('8.2', $versions);
	}

	public function testAWorkflowWithoutTheListIsAnError(): void
	{
		$this->expectException(\UnexpectedValueException::class);
		testedPhpVersions('{"include":[]}', "jobs:\n");
	}

	public function testReportsANewerReleaseOnceItIsOut(): void
	{
		$releases = array(
			self::release('8.7', '2031-12-31', '2027-11-18'), // not released yet
			self::release('8.6', '2030-12-31', '2026-11-19'),
			self::release('8.5', '2029-12-31'),
			self::release('8.4', '2028-12-31'),
		);
		$this->assertSame(array('PHP 8.6 is available: add it to CI?'),
			self::titles(array('8.4', '8.5'), $releases));
		$this->assertSame(array(), self::titles(array('8.4', '8.6'), $releases));
	}

	public function testReportsATestedReleaseFromItsEndOfSupportOn(): void
	{
		$releases = array(self::release('8.4', '2028-12-31'), self::release('8.2', '2026-12-31'));
		$this->assertSame(array(), self::titles(array('8.2', '8.4'), $releases));
		$this->assertSame(array('PHP 8.2 has reached its end of support: keep it in CI?'),
			self::titles(array('8.2', '8.4'), $releases, '2026-12-31'));
	}

	public function testATestedReleaseMissingFromTheDataIsAnError(): void
	{
		$this->expectException(\UnexpectedValueException::class);
		phpIssues(array('8.4'), array(self::release('8.5', '2029-12-31')), self::Today);
	}

	public function testUnexpectedDataIsAnError(): void
	{
		$this->expectException(\UnexpectedValueException::class);
		phpIssues(array('8.4'), array('message' => 'Not Found'), self::Today);
	}
}
