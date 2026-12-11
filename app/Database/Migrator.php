<?php

declare(strict_types=1);

namespace ServiceDesk\Database;

use PDO;
use RuntimeException;
use Throwable;

final readonly class Migrator
{
    public function __construct(
        private PDO $pdo,
        private string $directory
    ) {
    }

    private function files(?string $directory = null): array
    {
        $paths = glob(($directory ?? $this->directory) . '/*.sql');

        if ($paths === false || $paths === []) {
            throw new RuntimeException(
                'No migrations found.'
            );
        }

        sort($paths, SORT_STRING);

        $migrations = [];
        $numbers = [];

        foreach ($paths as $path) {
            $name = basename($path, '.sql');

            if (!preg_match(
                '/\A([0-9]{4})_[a-z0-9_]+\z/',
                $name,
                $matches
            )) {
                throw new RuntimeException(
                    "Invalid migration name: $name"
                );
            }

            $number = (int) $matches[1];

            if ($number === 0 || isset($numbers[$number])) {
                throw new RuntimeException(
                    "Invalid or duplicate migration number: $name"
                );
            }

            $numbers[$number] = true;

            $sql = file_get_contents($path);

            if ($sql === false || trim($sql) === '') {
                throw new RuntimeException(
                    "Empty or unreadable migration: $name"
                );
            }

            $migrations[$name] = [
                'sql' => $sql,
                'sha256' => hash('sha256', $sql),
            ];
        }

        return $migrations;
    }

    private function applied(): array
    {
        $exists = $this->pdo->query(
            "SELECT 1
             FROM sqlite_schema
             WHERE type = 'table'
               AND name = 'schema_migrations'"
        )->fetchColumn();

        if (!$exists) {
            return [];
        }

        return $this->pdo->query(
            'SELECT version, checksum
             FROM schema_migrations
             ORDER BY version'
        )->fetchAll(PDO::FETCH_KEY_PAIR);
    }

    private function validate(
        array $files,
        array $applied
    ): void {
        $expected = array_slice(
            array_keys($files),
            0,
            count($applied)
        );

        if (array_keys($applied) !== $expected) {
            throw new RuntimeException(
                'Unexpected migration history.'
            );
        }

        foreach ($applied as $version => $checksum) {
            if (!hash_equals(
                $files[$version]['sha256'],
                $checksum
            )) {
                throw new RuntimeException(
                    "Migration checksum mismatch: $version"
                );
            }
        }
    }

    private const HISTORY_SQL = 'CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY NOT NULL,
                    checksum TEXT NOT NULL
                        CHECK (length(checksum) = 64),
                    applied_at INTEGER NOT NULL
                ) STRICT';

    private static function schema(PDO $pdo): array
    {
        return $pdo->query(
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE NOT (type='table' AND name IN ('sqlite_stat1','sqlite_stat4'))
             ORDER BY type, name"
        )->fetchAll(PDO::FETCH_NUM);
    }

    // Reconstruct on the same SQLite runtime to compare exact schema SQL,
    // including STRICT, CHECK, implicit/explicit indexes and all triggers.
    private static function assertSchema(PDO $pdo, array $files, int $count): void
    {
        $ref = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $ref->exec('PRAGMA foreign_keys=ON');
        $ref->exec('PRAGMA trusted_schema=OFF');
        $ref->exec(self::HISTORY_SQL);
        foreach (array_slice($files, 0, $count) as $file) {
            $ref->exec($file['sql']);
        }
        if (self::schema($pdo) !== self::schema($ref)) {
            throw new RuntimeException('Unexpected database schema; baseline transition refused.');
        }
    }

    private function legacyHistory(array $files, array $applied): ?array
    {
        if (array_key_first($files) !== '0001_baseline' || !$applied || array_key_first($applied) === '0001_baseline') {
            return null;
        }
        $legacy = $this->files(dirname($this->directory) . '/legacy-0.9');
        if (count($legacy) !== 14) {
            throw new RuntimeException('Historical migration set incomplete.');
        }
        $this->validate($legacy, $applied);
        self::assertSchema($this->pdo, $legacy, count($applied));
        return $legacy;
    }

    private function assertIntegrity(): void
    {
        if ($this->pdo->query('PRAGMA integrity_check')->fetchAll(PDO::FETCH_COLUMN) !== ['ok'] ||
            $this->pdo->query('PRAGMA foreign_key_check')->fetchAll() !== []) {
            throw new RuntimeException('Database integrity or foreign key check failed.');
        }
    }

    public function status(): array
    {
        $files = $this->files();
        $applied = $this->applied();
        $legacy = $this->legacyHistory($files, $applied);
        if ($legacy !== null) {
            // Legacy history is not active baseline history. Read-only status
            // never adopts it or reports the conversion as already completed.
            return array_fill_keys(array_keys($files), 'pending');
        }
        $this->validate($files, $applied);
        if ($applied && array_key_first($files) === '0001_baseline') {
            self::assertSchema($this->pdo, $files, count($applied));
        }
        $result = [];
        foreach ($files as $version => $file) {
            $result[$version] = isset($applied[$version]) ? 'applied' : 'pending';
        }
        return $result;
    }

    public function migrate(): array
    {
        $files = $this->files();
        $completed = [];
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $this->pdo->exec(self::HISTORY_SQL);
            $applied = $this->applied();
            $legacy = $this->legacyHistory($files, $applied);
            $record = $this->pdo->prepare(
                'INSERT INTO schema_migrations (version, checksum, applied_at)
                 VALUES (:version, :checksum, :applied_at)'
            );
            $mark = static function(string $version, array $file) use ($record): void {
                $record->execute(['version'=>$version,'checksum'=>$file['sha256'],'applied_at'=>time()]);
            };
            if ($legacy !== null) {
                $this->assertIntegrity();
                // Older snapshots can finish their original chain on a staged copy.
                // With a fully migrated 0.9.4 database, no application DDL/DML runs.
                foreach ($legacy as $version => $file) {
                    if (isset($applied[$version])) continue;
                    $this->pdo->exec($file['sql']);
                    $mark($version, $file);
                }
                self::assertSchema($this->pdo, $files, 1);
                $this->assertIntegrity();
                // The verified pre-transition snapshot preserves the original rows,
                // timestamps and hashes. Do not execute baseline DDL against live tables.
                $this->pdo->exec('DELETE FROM schema_migrations');
                $mark('0001_baseline', $files['0001_baseline']);
                $completed[] = '0001_baseline';
                $applied = $this->applied();
            }
            $this->validate($files, $applied);
            if ($applied && array_key_first($files) === '0001_baseline') {
                self::assertSchema($this->pdo, $files, count($applied));
            }
            foreach ($files as $version => $file) {
                if (isset($applied[$version])) continue;
                $this->pdo->exec($file['sql']);
                $mark($version, $file);
                $completed[] = $version;
            }
            if (array_key_first($files) === '0001_baseline') {
                self::assertSchema($this->pdo, $files, count($files));
            }
            if ($this->pdo->query('PRAGMA foreign_key_check')->fetchAll() !== []) {
                throw new RuntimeException('Foreign key violations detected.');
            }
            $this->pdo->exec('COMMIT');
            return $completed;

        } catch (Throwable $exception) {
            try {
                $this->pdo->exec('ROLLBACK');
            } catch (Throwable $rollbackError) {
                throw new RuntimeException(
                    'Migration failed and rollback could not be completed.',
                    0,
                    $exception
                );
            }

            throw $exception;
        }
    }
}
