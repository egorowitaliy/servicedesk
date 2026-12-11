<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use PDO;
use RuntimeException;
use Throwable;

final readonly class ProfileFactorThrottle
{
    private int $limit;
    private int $window;
    private int $ban;

    public function __construct(
        private PDO $pdo,
        array $config
    ) {
        $this->limit = self::setting(
            $config, 'profile_max_failures', 3, 100
        );

        $this->window = self::setting(
            $config, 'profile_window_seconds', 60, 86400
        );

        $this->ban = self::setting(
            $config, 'profile_ban_seconds', 60, 86400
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
                'Invalid profile factor configuration.'
            );
        }

        return $value;
    }

    private function state(int $userId): ?array
    {
        if ($userId < 1) {
            throw new RuntimeException('Invalid user ID.');
        }

        $stmt = $this->pdo->prepare(
            'SELECT failures, window_started_at, blocked_until
             FROM profile_factor_limits
             WHERE user_id = ?'
        );

        $stmt->execute([$userId]);

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    // IP is intentionally not used for profile restrictions.
    public function blockedUntil(
        string $ip,
        int $userId,
        ?int $now = null
    ): int {
        $now ??= time();

        $state = $this->state($userId);

        $until = (int) ($state['blocked_until'] ?? 0);

        return $until > $now ? $until : 0;
    }

    public function recordFailure(
        string $ip,
        int $userId,
        ?int $now = null
    ): int {
        $this->pdo->exec('BEGIN IMMEDIATE');

        try {
            $now ??= time();

            $row = $this->state($userId);

            if (
                $row !== null
                && (int) $row['blocked_until'] > $now
            ) {
                $this->pdo->exec('COMMIT');

                return (int) $row['blocked_until'];
            }

            if (
                $row === null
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

            $until = $failures >= $this->limit
                ? $now + $this->ban
                : 0;

            $stmt = $this->pdo->prepare(
                'INSERT INTO profile_factor_limits (
                    user_id, failures,
                    window_started_at, blocked_until
                 ) VALUES (?, ?, ?, ?)
                 ON CONFLICT(user_id) DO UPDATE SET
                    failures = excluded.failures,
                    window_started_at = excluded.window_started_at,
                    blocked_until = excluded.blocked_until'
            );

            $stmt->execute([
                $userId, $failures, $started, $until,
            ]);

            $this->pdo->exec('COMMIT');

            return $until;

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
            'DELETE FROM profile_factor_limits
             WHERE user_id = ?
               AND blocked_until <= ?'
        );

        $stmt->execute([$userId, $now]);
    }
}
