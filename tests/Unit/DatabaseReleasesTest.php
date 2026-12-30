<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/

namespace Codeling\Bfstop\Tests\Unit;

use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__).'/ci/database-releases.php';

class DatabaseReleasesTest extends TestCase
{
	private const Today = '2026-12-29';

	private static function matrix(string ...$images): array
	{
		$entries = array_map(function ($db) { return array('db' => $db); }, $images);
		return matrixDatabases(json_encode(array('include' => $entries)));
	}

	private static function release(string $cycle, $eol, $lts = false, string $released = '2020-01-01'): array
	{
		return array('cycle' => $cycle, 'releaseDate' => $released, 'eol' => $eol, 'lts' => $lts);
	}

	private static function titles(array $matrix, array $releases): array
	{
		return array_column(databaseIssues($matrix, $releases, self::Today), 'title');
	}

	public function testReadsTheCyclesOfTheMatrix(): void
	{
		$this->assertSame(array('mysql' => array('8.4', '9.7'), 'postgres' => array('17')),
			self::matrix('mysql:9.7', 'postgres:17', 'mysql:8.4', 'mysql:9.7'));
	}

	public function testTheMatrixOfTheRepositoryIsUnderstood(): void
	{
		$matrix = matrixDatabases(file_get_contents(dirname(__DIR__).'/ci/matrix.json'));
		$this->assertSame(array('mariadb', 'mysql', 'postgres'), array_values(array_intersect(
			array('mariadb', 'mysql', 'postgres'), array_keys($matrix))));
	}

	public function testReportsANewerLongTermSupportReleaseOnly(): void
	{
		$releases = array('mariadb' => array(
			self::release('13.3', '2031-01-01', true, '2027-06-01'), // not released yet
			self::release('13.1', '2027-03-31'),                     // not LTS
			self::release('12.3', '2029-06-12', true),
			self::release('11.8', '2028-06-04', true),
			self::release('11.4', '2029-05-29', true),
		));
		$title = 'MariaDB %s is a new long-term support release: add it to the CI matrix?';
		$this->assertSame(array(sprintf($title, '11.8'), sprintf($title, '12.3')),
			self::titles(self::matrix('mariadb:11.4'), $releases));
		// 11.8 is older than the newest one tested
		$this->assertSame(array(), self::titles(self::matrix('mariadb:11.4', 'mariadb:12.3'), $releases));
	}

	public function testAReleaseWhichBecomesLongTermSupportLaterIsNotReportedBefore(): void
	{
		$releases = array('mysql' => array(
			self::release('9.7', '2034-04-30', '2027-01-01'),
			self::release('8.4', '2032-04-30', true),
		));
		$this->assertSame(array(), self::titles(self::matrix('mysql:8.4'), $releases));
	}

	public function testReportsEveryNewerMajorReleaseOfPostgresql(): void
	{
		$releases = array('postgres' => array(
			self::release('19', '2031-11-19'),
			self::release('18', '2030-11-14'),
			self::release('17', '2029-11-08'),
		));
		$this->assertSame(array(
			'PostgreSQL 18 is available: add it to the CI matrix?',
			'PostgreSQL 19 is available: add it to the CI matrix?',
		), self::titles(self::matrix('postgres:17'), $releases));
	}

	public function testReportsReleasesOfTheMatrixAtTheEndOfTheirSupport(): void
	{
		$releases = array('mysql' => array(
			self::release('9.7', self::Today, true),
			self::release('8.4', '2026-12-30', true),
			self::release('8.0', true, true),
			self::release('5.7', '2023-10-31', true), // not in the matrix
		));
		$this->assertSame(array(
			'MySQL 8.0 has reached its end of support: keep it in the CI matrix?',
			'MySQL 9.7 has reached its end of support: keep it in the CI matrix?',
		), self::titles(self::matrix('mysql:8.0', 'mysql:8.4', 'mysql:9.7'), $releases));
	}

	public static function unexpectedData(): array
	{
		return array(
			'no data' => array(null),
			'empty list' => array(array()),
			'cycle of the matrix missing' => array(array(self::release('9.7', false))),
			'cycle is not a version' => array(array(self::release('8.4', false), self::release('@someone', false))),
			'end of support missing' => array(array(array('cycle' => '8.4'))),
		);
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('unexpectedData')]
	public function testUnexpectedDataIsAnError($releases): void
	{
		$this->expectException(\UnexpectedValueException::class);
		databaseIssues(self::matrix('mysql:8.4'), array('mysql' => $releases), self::Today);
	}

	public function testAnUnknownImageInTheMatrixIsAnError(): void
	{
		$this->expectException(\UnexpectedValueException::class);
		self::matrix('sqlite:3');
	}
}
