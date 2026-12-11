<?php

declare(strict_types=1);

use ServiceDesk\Database\Database;
use ServiceDesk\Database\Migrator;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    return;
}

umask(0077);

try {
    $command = $argv[1] ?? 'help';

    if ($command === 'help') {
        echo <<<HELP
ServiceDesk database management

Usage:
  php bin/database.php migrate
  php bin/database.php status
  php bin/database.php check

HELP;

        exit(0);
    }

    if (!in_array(
        $command,
        ['migrate', 'status', 'check'],
        true
    )) {
        throw new RuntimeException('Unknown command.');
    }

    $config = require dirname(__DIR__)
        . '/app/bootstrap.php';

    $pdo = Database::connect(
        $config['database'],
        create: $command === 'migrate'
    );

    $migrator = new Migrator(
        $pdo,
        APP_ROOT . '/database/migrations'
    );

    switch ($command) {
        case 'migrate':
            $completed = $migrator->migrate();

            foreach ($completed as $version) {
                echo "APPLIED: $version", PHP_EOL;
            }

            echo $completed === []
                ? "No pending migrations.\n"
                : "Migration completed successfully.\n";

            break;

        case 'status':
            foreach ($migrator->status() as $version => $status) {
                printf(
                    "%-40s %s\n",
                    $version,
                    strtoupper($status)
                );
            }

            break;

        case 'check':
            $integrity = $pdo->query(
                'PRAGMA integrity_check'
            )->fetchAll(PDO::FETCH_COLUMN);

            $foreignKeys = $pdo->query(
                'PRAGMA foreign_key_check'
            )->fetchAll();

            $status = $migrator->status();

            $pending = count(
                array_filter(
                    $status,
                    static fn(string $value): bool =>
                        $value === 'pending'
                )
            );

            printf(
                "SQLite version: %s\n",
                $pdo->query(
                    'SELECT sqlite_version()'
                )->fetchColumn()
            );

            printf(
                "Journal mode: %s\n",
                $pdo->query(
                    'PRAGMA journal_mode'
                )->fetchColumn()
            );

            printf(
                "Foreign keys enabled: %s\n",
                $pdo->query(
                    'PRAGMA foreign_keys'
                )->fetchColumn()
            );

            printf(
                "Integrity: %s\n",
                implode(', ', $integrity)
            );

            printf(
                "Foreign key violations: %d\n",
                count($foreignKeys)
            );

            printf(
                "Pending migrations: %d\n",
                $pending
            );

            if (
                $integrity !== ['ok']
                || $foreignKeys !== []
                || $pending !== 0
            ) {
                throw new RuntimeException(
                    'Database check failed.'
                );
            }

            echo "Database check: OK\n";

            break;
    }

} catch (Throwable $exception) {
    fwrite(
        STDERR,
        'ERROR: ' . $exception->getMessage() . PHP_EOL
    );

    exit(1);
}
