<?php

declare(strict_types=1);

define('APP_ROOT', dirname(__DIR__));

spl_autoload_register(
    static function (string $class): void {
        $prefix = 'ServiceDesk\\';

        if (!str_starts_with($class, $prefix)) {
            return;
        }

        $relative = substr($class, strlen($prefix));

        $file = APP_ROOT . '/app/'
            . str_replace('\\', '/', $relative)
            . '.php';

        if (is_file($file)) {
            require $file;
        }
    }
);

