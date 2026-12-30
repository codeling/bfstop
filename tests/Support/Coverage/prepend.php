<?php
/*
 * @package BFStop Plugin (bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/
// The auto_prepend_file of the PHP processes the tests start while coverage is
// measured (see ChildCoverage): records the lines the process runs, and leaves
// them in a file of $BFSTOP_COVERAGE_DIR when it ends.

if (getenv('BFSTOP_COVERAGE_DIR') && function_exists('pcov\\start'))
{
	\pcov\start();
	register_shutdown_function(static function ()
	{
		// registered anew, to run after the shutdown functions which the code
		// being measured has registered meanwhile
		register_shutdown_function(static function ()
		{
			\pcov\stop();
			$lines = array_filter(\pcov\collect(),
				static fn ($file) => stripos($file, 'bfstop') !== false, ARRAY_FILTER_USE_KEY);
			if ($lines !== array())
			{
				$file = getenv('BFSTOP_COVERAGE_DIR').'/'.bin2hex(random_bytes(12));
				file_put_contents($file.'.tmp', serialize($lines));
				rename($file.'.tmp', $file.'.lines');
			}
		});
	});
}
