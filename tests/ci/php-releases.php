<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
// Compares the PHP versions CI tests on - those of the matrix of the
// integration tests (tests/ci/matrix.json) and of the unit tests
// (.github/workflows/ci.yml) - with the releases of PHP; used by
// .github/workflows/php-versions.yml.
//
//   php tests/ci/php-releases.php PHP.json
//       the file is the answer of https://endoflife.date/api/php.json. Prints
//       a JSON list of the issues to open ({title, body}):
//         - a release newer than any CI tests
//         - a release CI tests which has reached its end of support
//
// Data which doesn't look as expected is an error, not "nothing to report".

require_once __DIR__.'/database-releases.php';

/**
 * @param string $matrixJson the text of tests/ci/matrix.json
 * @param string $workflow   the text of .github/workflows/ci.yml
 * @return array the PHP versions CI tests, ascending
 */
function testedPhpVersions($matrixJson, $workflow)
{
	$matrix = json_decode($matrixJson, true);
	$entries = is_array($matrix) && is_array($matrix['include'] ?? null) ? $matrix['include'] : array();
	$versions = array();
	foreach ($entries as $entry)
	{
		$versions[] = is_array($entry) ? ($entry['php'] ?? '') : '';
	}
	// the list of the unit tests, "php: ['8.2', '8.4']"
	if (!preg_match('/^\s*php:\s*\[([^\]]*)\]\s*$/m', $workflow, $m))
	{
		throw new UnexpectedValueException('No list of PHP versions in ci.yml');
	}
	foreach (explode(',', $m[1]) as $version)
	{
		$versions[] = trim($version, " '\"");
	}
	foreach ($versions as $version)
	{
		if (!is_string($version) || !preg_match('/^\d+\.\d+$/', $version))
		{
			throw new UnexpectedValueException('Not a PHP version: '.json_encode($version));
		}
	}
	$versions = array_unique($versions);
	usort($versions, 'version_compare');
	return $versions;
}

/**
 * @param array  $tested   of testedPhpVersions()
 * @param mixed  $releases decoded answer of endoflife.date
 * @param string $today    YYYY-MM-DD
 * @return array of array(title, body)
 */
function phpIssues(array $tested, $releases, $today)
{
	$cycles = releaseCycles($releases, 'php');
	$source = 'https://endoflife.date/php';
	$where = 'the matrix (`tests/ci/matrix.json`) and the unit tests (`.github/workflows/ci.yml`)';
	$issues = array();
	foreach ($tested as $version)
	{
		if (!isset($cycles[$version]))
		{
			throw new UnexpectedValueException("PHP $version of CI is not in the release data");
		}
		$eol = $cycles[$version]['eol'] ?? null;
		if (reached($eol, $today))
		{
			$since = is_string($eol) ? " on $eol" : '';
			$issues[] = array(
				'title' => "PHP $version has reached its end of support: keep it in CI?",
				'body' => "The support of PHP $version ended$since ($source). CI still tests it, see $where. Keep it as long as BFStop is to run on it (`composer.json` and the README name the oldest version), else remove it.",
			);
		}
	}
	$newest = end($tested);
	uksort($cycles, 'version_compare');
	foreach ($cycles as $cycle => $release)
	{
		$cycle = (string) $cycle;
		if (version_compare($cycle, $newest, '<=') || !reached($release['releaseDate'] ?? null, $today))
		{
			continue;
		}
		$issues[] = array(
			'title' => "PHP $cycle is available: add it to CI?",
			'body' => "PHP $cycle is released ($source) and newer than the versions CI tests. To test it: add it to $where, and see what the tests say.",
		);
	}
	return $issues;
}

function phpReleasesMain(array $argv)
{
	if (count($argv) !== 2)
	{
		fwrite(STDERR, "Usage: php-releases.php PHP.json\n");
		return 2;
	}
	try
	{
		$tested = testedPhpVersions(file_get_contents(__DIR__.'/matrix.json'),
			file_get_contents(dirname(__DIR__, 2).'/.github/workflows/ci.yml'));
		$issues = phpIssues($tested, json_decode(file_get_contents($argv[1]), true), gmdate('Y-m-d'));
		echo json_encode($issues, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n";
	}
	catch (UnexpectedValueException $e)
	{
		fwrite(STDERR, $e->getMessage()."\n");
		return 1;
	}
	return 0;
}

if (PHP_SAPI === 'cli' && isset($argv[0]) && realpath($argv[0]) === __FILE__)
{
	exit(phpReleasesMain($argv));
}
