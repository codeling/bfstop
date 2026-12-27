<?php
// Runs INSIDE joomla1: menu items in the main menu for the password reset and
// the username reminder forms of com_users (checklist case h6).
//   php /rig/menu.php on|off
define('_JEXEC', 1);
define('JPATH_BASE', '/var/www/html');
require JPATH_BASE.'/includes/defines.php';
require JPATH_BASE.'/includes/framework.php';

use Joomla\CMS\Factory;
use Joomla\CMS\Table\Menu;
use Joomla\Database\DatabaseInterface;

// the menu table needs an application: a site application without a web
// session, as tests/bootstrap.php makes one
$_SERVER['HTTP_HOST'] = 'localhost';
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$container = Factory::getContainer();
foreach (array('session', 'session.web', 'session.web.site', 'JSession', \Joomla\CMS\Session\Session::class,
	\Joomla\Session\Session::class, \Joomla\Session\SessionInterface::class) as $alias)
{
	$container->alias($alias, 'session.cli');
}
Factory::$application = $container->get(\Joomla\CMS\Application\SiteApplication::class);

$db = $container->get(DatabaseInterface::class);
$component = (int) $db->setQuery("SELECT extension_id FROM #__extensions WHERE type = 'component' AND element = 'com_users'")->loadResult();

foreach (array('reset' => 'Password Reset', 'remind' => 'Username Reminder') as $view => $title)
{
	$table = new Menu($db);
	$alias = 'rig-'.$view;
	if ($table->load(array('alias' => $alias, 'client_id' => 0)))
	{
		$table->delete($table->id);
		$table = new Menu($db);
	}
	if (($argv[1] ?? 'on') === 'off')
	{
		continue;
	}
	$table->setLocation(1, 'last-child');
	$ok = $table->save(array(
		'menutype' => 'mainmenu', 'title' => $title, 'alias' => $alias,
		'link' => 'index.php?option=com_users&view='.$view, 'type' => 'component',
		'component_id' => $component, 'parent_id' => 1, 'published' => 1,
		'access' => 1, 'language' => '*', 'client_id' => 0, 'img' => ' ', 'params' => '{}',
	));
	if (!$ok)
	{
		fwrite(STDERR, "menu.php: $title: ".$table->getError()."\n");
		exit(1);
	}
}
