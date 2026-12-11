<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use PDO;
use Throwable;

final readonly class LimitCleanup
{
    private const TABLES = [
        'login_ip_limits',
        'login_account_limits',
        'two_factor_limits',
        'reauth_limits',
        'profile_factor_limits',
        'registration_limits',
    ];

    private const WINDOW_RETENTION = 172800;
    private const BAN_RETENTION = 86400;

    public function __construct(
        private PDO $pdo
    ) {
    }

    public function run(
        ?int $now = null,
        bool $dryRun = false
    ): array {
        $this->pdo->exec(
            $dryRun ? 'BEGIN' : 'BEGIN IMMEDIATE'
        );

        try {
            $now ??= time();

            $windowCutoff = $now - self::WINDOW_RETENTION;
            $banCutoff = $now - self::BAN_RETENTION;

            $result = [];

            foreach (self::TABLES as $table) {
                $sql = (
                    $dryRun ? 'SELECT COUNT(*) FROM ' : 'DELETE FROM '
                ) . $table . '
                    WHERE window_started_at <= ?
                      AND blocked_until <= ?';

                $stmt = $this->pdo->prepare($sql);

                $stmt->execute([
                    $windowCutoff,
                    $banCutoff,
                ]);

                $result[$table] = $dryRun
                    ? (int) $stmt->fetchColumn()
                    : $stmt->rowCount();

                $stmt->closeCursor();
            }

            $this->pdo->exec('COMMIT');

            return $result;

        } catch (Throwable $error) {
            $this->pdo->exec('ROLLBACK');

            throw $error;
        }
    }
}
