<?php

declare(strict_types=1);

require_once __DIR__ . '/autoload.php';

$defaults = require APP_ROOT . '/config/defaults.php';
$localFile = APP_ROOT . '/config/local.php';

if (!is_file($localFile)) {
    throw new RuntimeException(
        'Local configuration is missing.'
    );
}

$local = require $localFile;

if (!is_array($defaults) || !is_array($local)) {
    throw new RuntimeException('Invalid configuration.');
}

$config = ServiceDesk\Core\Configuration::merge($defaults, $local);

if (!date_default_timezone_set($config['timezone'])) {
    throw new RuntimeException('Invalid timezone.');
}

$version = file_get_contents(APP_ROOT . '/VERSION');

if ($version === false || trim($version) === '') {
    throw new RuntimeException('Invalid application version.');
}

define('APP_VERSION', trim($version));

function e(string $value): string
{
    return htmlspecialchars(
        $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

return $config;
