<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
namespace Codeling\Bfstop\Tests\Support\Coverage;

use PHPUnit\Event\TestRunner\ExecutionFinished;
use PHPUnit\Event\TestRunner\ExecutionFinishedSubscriber;
use PHPUnit\Event\TestRunner\ExecutionStarted;
use PHPUnit\Event\TestRunner\ExecutionStartedSubscriber;
use PHPUnit\Runner\CodeCoverage;
use PHPUnit\Runner\Extension\Extension;
use PHPUnit\Runner\Extension\Facade;
use PHPUnit\Runner\Extension\ParameterCollection;
use PHPUnit\TextUI\Configuration\Configuration;

/**
 * Adds to PHPUnit's coverage report what the processes started by the tests
 * run: the fixtures, the web servers and Joomla's console. PHPUnit only sees
 * its own process. Those which run the copies installed in the Joomla site
 * are counted for the files of this checkout the copies were made of.
 *
 * Does nothing unless coverage is measured, with pcov.
 */
class ChildCoverage implements Extension
{
	/** directory of the Joomla site => directory of this repository */
	private const Installed = array(
		'libraries/bfstop/' => 'library/',
		'plugins/system/bfstop/' => 'plugin/',
		'plugins/task/bfstop/' => 'task/',
		'plugins/quickicon/bfstop/' => 'quickicon/',
		'plugins/console/bfstop/' => 'console/',
		'administrator/components/com_bfstop/' => 'component/admin/',
		'components/com_bfstop/' => 'component/site/',
	);

	private ?string $dir = null;

	public function bootstrap(Configuration $configuration, Facade $facade, ParameterCollection $parameters): void
	{
		$facade->registerSubscribers(
			new class($this) implements ExecutionStartedSubscriber
			{
				public function __construct(private ChildCoverage $coverage) {}
				public function notify(ExecutionStarted $event): void { $this->coverage->start(); }
			},
			new class($this) implements ExecutionFinishedSubscriber
			{
				public function __construct(private ChildCoverage $coverage) {}
				public function notify(ExecutionFinished $event): void { $this->coverage->finish(); }
			});
	}

	/**
	 * Has the PHP processes started from now on load prepend.php, through an
	 * ini file of their own.
	 */
	public function start(): void
	{
		if (!CodeCoverage::instance()->isActive() || !extension_loaded('pcov'))
		{
			return;
		}
		$this->dir = sys_get_temp_dir().'/bfstop-coverage-'.bin2hex(random_bytes(6));
		mkdir($this->dir.'/ini', 0700, true);
		file_put_contents($this->dir.'/ini/coverage.ini', 'auto_prepend_file="'.__DIR__.'/prepend.php"'."\n".
			// the checkout and the Joomla site
			'pcov.directory="/"'."\n".'pcov.enabled=1'."\n");
		// an empty entry stands for the directory PHP reads anyway
		putenv('PHP_INI_SCAN_DIR='.getenv('PHP_INI_SCAN_DIR').PATH_SEPARATOR.$this->dir.'/ini');
		putenv('BFSTOP_COVERAGE_DIR='.$this->dir);
	}

	public function finish(): void
	{
		if ($this->dir === null)
		{
			return;
		}
		$covered = array();
		foreach (glob($this->dir.'/*.lines') as $result)
		{
			foreach (unserialize(file_get_contents($result), array('allowed_classes' => false)) as $file => $lines)
			{
				$file = $this->sourceFile($file);
				if ($file === null)
				{
					continue;
				}
				foreach ($lines as $line => $hits)
				{
					// 1: run, -1: not run
					$covered[$file][$line] = max($covered[$file][$line] ?? -1, $hits > 0 ? 1 : -1);
				}
			}
			unlink($result);
		}
		if ($covered !== array())
		{
			$report = CodeCoverage::instance()->codeCoverage();
			// by the type append() asks for: PHPUnit's phar (CI uses it) has
			// its own names for the classes of the libraries it bundles
			$data = (new \ReflectionMethod($report, 'append'))->getParameters()[0]->getType()->getName();
			$report->append($data::fromXdebugWithoutPathCoverage($covered), 'child processes');
		}
		array_map('unlink', glob($this->dir.'/ini/*'));
		array_map('unlink', glob($this->dir.'/*.tmp'));
		rmdir($this->dir.'/ini');
		rmdir($this->dir);
		$this->dir = null;
	}

	/**
	 * The file of this repository which $file is, or is an unchanged copy of
	 * in the Joomla site; else $file itself (the report's filter drops it).
	 */
	private function sourceFile(string $file): ?string
	{
		$joomla = getenv('JOOMLA_ROOT') ? realpath(getenv('JOOMLA_ROOT')) : false;
		if ($joomla === false || !str_starts_with($file, $joomla.'/'))
		{
			return is_file($file) ? $file : null;
		}
		$relative = substr($file, strlen($joomla) + 1);
		foreach (self::Installed as $installed => $source)
		{
			if (!str_starts_with($relative, $installed))
			{
				continue;
			}
			$original = dirname(__DIR__, 3).'/'.$source.substr($relative, strlen($installed));
			// the line numbers only fit if the copy is the same
			return is_file($original) && is_file($file) && md5_file($original) === md5_file($file)
				? $original : null;
		}
		return null;
	}
}
