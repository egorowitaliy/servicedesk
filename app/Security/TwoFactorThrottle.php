<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use PDO;
use RuntimeException;
use Throwable;

final readonly class TwoFactorThrottle
{
    private int $window;
    private int $ipLimit;
    private int $ipBan;
    private int $accountLimit;
    private int $accountBan;

    public function __construct(
        private PDO $pdo,
        array $config
    ) {
        $this->window = self::setting(
            $config, 'attempt_window_seconds', 60, 86400
        );

        $this->ipLimit = self::setting(
            $config, 'ip_max_failures', 3, 100
        );

        $this->ipBan = self::setting(
            $config, 'ip_ban_seconds', 60, 86400
        );

        $this->accountLimit = self::setting(
            $config, 'account_max_failures', 3, 100
        );

        $this->accountBan = self::setting(
            $config, 'account_ban_seconds', 60, 86400
        );
    }

    private static function setting(
        array $config,
        string $key,
        int $min,
        int $max
    ): int {
        $value = $config[$key] ?? null;

        if (
            !is_int($value)
            || $value < $min
            || $value > $max
        ) {
            throw new RuntimeException(
                'Invalid TOTP throttle configuration.'
            );
        }

        return $value;
    }

    private function accountKey(int $userId): string
    {
        if ($userId < 1) {
            throw new RuntimeException('Invalid user ID.');
        }

        return (string) $userId;
    }

    public function blockedUntil(
        string $ip,
        int $userId,
        ?int $now = null
    ): int {
        $now ??= time();
        $ip = LoginThrottle::normalizeIp($ip);
        $account = $this->accountKey($userId);

        $stmt = $this->pdo->prepare(
            "SELECT COALESCE(MAX(blocked_until), 0)
             FROM two_factor_limits
             WHERE blocked_until > ?
               AND (
                   (scope = 'ip' AND subject = ?)
                   OR
                   (scope = 'account' AND subject = ?)
               )"
        );

        $stmt->execute([$now, $ip, $account]);

        return (int) $stmt->fetchColumn();
    }

    private function failure(
        string $scope,
        string $subject,
        int $limit,
        int $ban,
        int $now
    ): int {
        $select = $this->pdo->prepare(
            'SELECT failures, window_started_at, blocked_until
             FROM two_factor_limits
             WHERE scope = ? AND subject = ?'
        );

        $select->execute([$scope, $subject]);

        $row = $select->fetch();

        if (
            $row === false
            || (int) $row['blocked_until'] > 0
            || $now >= (int) $row['window_started_at']
                + $this->window
        ) {
            $failures = 1;
            $started = $now;
        } else {
            $failures = (int) $row['failures'] + 1;
            $started = (int) $row['window_started_at'];
        }

        $until = $failures >= $limit
            ? $now + $ban
            : 0;

        $stmt = $this->pdo->prepare(
            'INSERT INTO two_factor_limits (
                scope, subject, failures,
                window_started_at, blocked_until, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(scope, subject) DO UPDATE SET
                failures = excluded.failures,
                window_started_at = excluded.window_started_at,
                blocked_until = excluded.blocked_until,
                updated_at = excluded.updated_at'
        );

        $stmt->execute([
            $scope,
            $subject,
            $failures,
            $started,
            $until,
            $now,
        ]);

        return $until;
    }

    public function recordFailure(
        string $ip,
        int $userId,
        ?int $now = null
    ): int {
        return $this->recordFailureDetails(
            $ip, $userId, $now
        )['blocked_until'];
    }

    public function recordFailureDetails(
        string $ip,
        int $userId,
        ?int $now = null
    ): array {
        $ip = LoginThrottle::normalizeIp($ip);
        $account = $this->accountKey($userId);

        $this->pdo->exec('BEGIN IMMEDIATE');

        try {
            $now ??= time();

            $until = $this->blockedUntil(
                $ip,
                $userId,
                $now
            );

            if ($until > 0) {
                $this->pdo->exec('COMMIT');

                return [
                    'blocked_until' => $until,
                    'ip_ban_created' => false,
                ];
            }

            $cleanup = $this->pdo->prepare(
                'DELETE FROM two_factor_limits
                 WHERE updated_at <= ?
                   AND blocked_until <= ?'
            );

            $cleanup->execute([
                $now - $this->window,
                $now,
            ]);

            $ipUntil = $this->failure(
                'ip',
                $ip,
                $this->ipLimit,
                $this->ipBan,
                $now
            );

            $accountUntil = $this->failure(
                'account',
                $account,
                $this->accountLimit,
                $this->accountBan,
                $now
            );

            $this->pdo->exec('COMMIT');

            return [
                'blocked_until' => max(
                    $ipUntil, $accountUntil
                ),
                'ip_ban_created' => $ipUntil > 0,
            ];

        } catch (Throwable $error) {
            $this->pdo->exec('ROLLBACK');

            throw $error;
        }
    }

    public function clearAfterSuccess(
        int $userId,
        ?int $now = null
    ): void {
        $now ??= time();

        $stmt = $this->pdo->prepare(
            "DELETE FROM two_factor_limits
             WHERE scope = 'account'
               AND subject = ?
               AND blocked_until <= ?"
        );

        $stmt->execute([
            $this->accountKey($userId),
            $now,
        ]);
    }
}
