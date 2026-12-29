<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
// Compares the database images of the matrix of the integration tests
// (tests/ci/matrix.json) with the releases of the databases; used by
// .github/workflows/database-versions.yml.
//
//   php tests/ci/database-releases.php MARIADB.json MYSQL.json POSTGRESQL.json
//       the files are the answers of https://endoflife.date/api/<product>.json
//       for mariadb, mysql and postgresql. Prints a JSON list of the issues to
//       open ({title, body}):
//         - a long-term support release (PostgreSQL: any major release) newer
//           than any of that database in the matrix
//         - a release in the matrix which has reached its end of support
//
// Data which doesn't look as expected is an error, not "nothing to report".

/** image name in the matrix => its product on endoflife.date, and its name */
const DatabaseProducts = array(
	'mariadb'  => array('product' => 'mariadb', 'name' => 'MariaDB'),
	'mysql'    => array('product' => 'mysql', 'name' => 'MySQL'),
	'postgres' => array('product' => 'postgresql', 'name' => 'PostgreSQL'),
);

/** @return array image => release cycles of the matrix (the text of tests/ci/matrix.json), ascending */
function matrixDatabases($matrixJson)
{
	$matrix = json_decode($matrixJson, true);
	$entries = is_array($matrix) && is_array($matrix['include'] ?? null) ? $matrix['include'] : array();
	$databases = array();
	foreach ($entries as $entry)
	{
		$db = is_array($entry) ? ($entry['db'] ?? '') : '';
		if (!preg_match('/^([a-z]+):(\d+(?:\.\d+)?)$/', $db, $m) || !isset(DatabaseProducts[$m[1]]))
		{
			throw new UnexpectedValueException("Not a known database image in the matrix: '$db'");
		}
		$databases[$m[1]][$m[2]] = $m[2];
	}
	foreach ($databases as $image => $cycles)
	{
		usort($cycles, 'version_compare');
		$databases[$image] = $cycles;
	}
	return $databases;
}

/**
 * @return bool whether a field of endoflife.date - a date, or true/false - has
 *              happened by $today (YYYY-MM-DD)
 */
function reached($value, $today)
{
	if (is_bool($value))
	{
		return $value;
	}
	if (is_string($value) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $value))
	{
		return $value <= $today;
	}
	throw new UnexpectedValueException('Neither a date nor true/false: '.json_encode($value));
}

/** @return array cycle => its data */
function releaseCycles($releases, $product)
{
	$cycles = array();
	foreach (is_array($releases) ? $releases : array() as $release)
	{
		$cycle = is_array($release) ? ($release['cycle'] ?? null) : null;
		// the cycle ends up in the title of an issue: only a version number
		if (!is_string($cycle) || !preg_match('/^\d+(\.\d+)?$/', $cycle))
		{
			throw new UnexpectedValueException("Unexpected release data for $product");
		}
		$cycles[$cycle] = $release;
	}
	if (count($cycles) === 0)
	{
		throw new UnexpectedValueException("No release data for $product");
	}
	return $cycles;
}

/**
 * @param array  $matrix   of matrixDatabases()
 * @param array  $releases image => decoded answer of endoflife.date
 * @param string $today    YYYY-MM-DD
 * @return array of array(title, body)
 */
function databaseIssues(array $matrix, array $releases, $today)
{
	$issues = array();
	foreach ($matrix as $image => $tested)
	{
		$name = DatabaseProducts[$image]['name'];
		$product = DatabaseProducts[$image]['product'];
		$cycles = releaseCycles($releases[$image] ?? null, $product);
		$source = "https://endoflife.date/$product";
		foreach ($tested as $cycle)
		{
			if (!isset($cycles[$cycle]))
			{
				throw new UnexpectedValueException("$name $cycle of the matrix is not in the release data");
			}
			$eol = $cycles[$cycle]['eol'] ?? null;
			if (reached($eol, $today))
			{
				$since = is_string($eol) ? " on $eol" : '';
				$issues[] = array(
					'title' => "$name $cycle has reached its end of support: keep it in the CI matrix?",
					'body' => "The support of $name $cycle ended$since ($source). The CI matrix (`tests/ci/matrix.json`) still tests `$image:$cycle`. Keep it as long as BFStop is to support it (Joomla! may still do so), else remove its entries, and add a supported release where the matrix then lacks one.",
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
			// PostgreSQL supports every major release for five years
			if ($image !== 'postgres' && !reached($release['lts'] ?? false, $today))
			{
				continue;
			}
			$what = $image === 'postgres' ? 'is available' : 'is a new long-term support release';
			$issues[] = array(
				'title' => "$name $cycle $what: add it to the CI matrix?",
				'body' => "$name $cycle $what ($source) and newer than the $name versions the CI matrix tests. To test it: add an entry to `tests/ci/matrix.json` with the image `$image:$cycle` and its digest, and see what the tests say.",
			);
		}
	}
	return $issues;
}

function databaseReleasesMain(array $argv)
{
	if (count($argv) !== 4)
	{
		fwrite(STDERR, "Usage: database-releases.php MARIADB.json MYSQL.json POSTGRESQL.json\n");
		return 2;
	}
	try
	{
		$releases = array(
			'mariadb' => json_decode(file_get_contents($argv[1]), true),
			'mysql' => json_decode(file_get_contents($argv[2]), true),
			'postgres' => json_decode(file_get_contents($argv[3]), true),
		);
		$matrix = matrixDatabases(file_get_contents(__DIR__.'/matrix.json'));
		echo json_encode(databaseIssues($matrix, $releases, gmdate('Y-m-d')), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n";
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
	exit(databaseReleasesMain($argv));
}
