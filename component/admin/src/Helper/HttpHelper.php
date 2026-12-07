<?php
/*
 * @package BFStop Component (com_bfstop) for Joomla!
 * @author Bernhard Froehler
 * @copyright (C) Bernhard Froehler
 * @license GNU/GPLv3 http://www.gnu.org/licenses/gpl-3.0.html
**/

namespace Codeling\Component\Bfstop\Administrator\Helper;

defined('_JEXEC') or die;

use Joomla\CMS\Version;
use Joomla\Http\Http;
use Joomla\Http\HttpFactory;

/**
 * The HTTP client of the component's own requests (the .htaccess check,
 * Cloudflare's address ranges). Joomla's Joomla\CMS\Http\HttpFactory is
 * deprecated since Joomla 6.0 (removed in 8.0): this is the framework's
 * factory, which Joomla 5 and 6 both have, with what the CMS one added -
 * Joomla's user agent, unless $options give one.
 */
class HttpHelper
{
	/**
	 * @param array                $options  client options, see Joomla\Http\Http
	 * @param string[]|string|null $adapters the transports to choose from, in this order; all if null
	 * @throws \RuntimeException if none of them is available
	 */
	public static function client(array $options = array(), $adapters = null): Http
	{
		if (!isset($options['userAgent']))
		{
			$options['userAgent'] = (new Version())->getUserAgent('Joomla', true, false);
		}
		return (new HttpFactory())->getHttp($options, $adapters);
	}
}
