<?php

declare(strict_types=1);

use ServiceDesk\Database\Database;
use ServiceDesk\Database\Migrator;
use ServiceDesk\Services\FirstAdministrator;
use ServiceDesk\Security\Passwords;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    return;
}

umask(0077);

try {
    if ($argc !== 3) {
        throw new RuntimeException(
            'Usage: php bin/create-admin.php LOGIN FULL_NAME'
        );
    }

    $config = require dirname(__DIR__)
        . '/app/bootstrap.php';

    [$login, $fullName] = FirstAdministrator::identity($argv[1], $argv[2]);

    $pdo = Database::connect($config['database']);

    $migrator = new Migrator(
        $pdo,
        APP_ROOT . '/database/migrations'
    );

    if (in_array(
        'pending',
        $migrator->status(),
        true
    )) {
        throw new RuntimeException(
            'Pending database migrations.'
        );
    }

    $passwords = new Passwords(
        $config['password_security']
    );

    $password = fgets(STDIN, 2048);

    if ($password === false) {
        throw new RuntimeException(
            'Password must be supplied through STDIN.'
        );
    }

    if (str_ends_with($password, "\n")) {
        $password = substr($password, 0, -1);
    }

    if (!$passwords->acceptable($password)) {
        throw new RuntimeException(
            'Password does not meet security requirements.'
        );
    }

    $id = FirstAdministrator::create($pdo, $passwords, $login, $fullName, $password);
    unset($password);

    printf(
        "Administrator created: ID=%d, login=%s\n",
        $id,
        $login
    );

} catch (Throwable $error) {
    fwrite(
        STDERR,
        'ERROR: ' . $error->getMessage() . PHP_EOL
    );

    exit(1);
}
