<?php

declare(strict_types=1);

namespace ServiceDesk\Database;

use PDO;
use RuntimeException;

final class Database
{
    public static function connect(
        array $config,
        bool $create = false
    ): PDO {
        $path = $config['path'];

        if (!str_starts_with($path, '/')) {
            $path = APP_ROOT . '/' . $path;
        }

        if (!is_dir(dirname($path))) {
            throw new RuntimeException(
                'Database directory does not exist.'
            );
        }

        if (!$create && !is_file($path)) {
            throw new RuntimeException(
                'Database has not been initialized.'
            );
        }

        $mode = strtoupper(
            $config['journal_mode'] ?? 'DELETE'
        );

        if ($mode !== 'DELETE') {
            throw new RuntimeException(
                'Unsupported database journal mode.'
            );
        }

        $timeout = (int) (
            $config['busy_timeout_ms'] ?? 5000
        );

        if ($timeout < 0 || $timeout > 60000) {
            throw new RuntimeException(
                'Invalid database busy timeout.'
            );
        }

        $pdo = new PDO(
            'sqlite:' . $path,
            null,
            null,
            [
                PDO::ATTR_ERRMODE =>
                    PDO::ERRMODE_EXCEPTION,

                PDO::ATTR_DEFAULT_FETCH_MODE =>
                    PDO::FETCH_ASSOC,

                PDO::ATTR_STRINGIFY_FETCHES =>
                    false,
            ]
        );

        $pdo->exec("PRAGMA busy_timeout = $timeout");
        $pdo->exec('PRAGMA foreign_keys = ON');
        $pdo->exec('PRAGMA synchronous = FULL');
        $pdo->exec('PRAGMA trusted_schema = OFF');

        if (
            (int) $pdo->query(
                'PRAGMA foreign_keys'
            )->fetchColumn() !== 1
        ) {
            throw new RuntimeException(
                'Foreign keys are not enabled.'
            );
        }

        $actualMode = strtoupper(
            (string) $pdo->query(
                'PRAGMA journal_mode'
            )->fetchColumn()
        );

        if ($actualMode !== $mode) {
            throw new RuntimeException(
                'Unexpected database journal mode.'
            );
        }

        return $pdo;
    }
}
