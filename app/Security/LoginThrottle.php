<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use PDO;
use RuntimeException;
use Throwable;

final readonly class LoginThrottle
{
    private int $maxFailures;
    private int $window;
    private int $ban;

    public function __construct(
        private PDO $pdo,
        array $config
    ) {
        $this->maxFailures = (int) $config['max_failures'];
        $this->window = (int) $config['window_seconds'];
        $this->ban = (int) $config['ban_seconds'];

        if (
            $this->maxFailures < 1
            || $this->maxFailures > 100
            || $this->window < 60
            || $this->window > 86400
            || $this->ban < 60
            || $this->ban > 2592000
        ) {
            throw new RuntimeException(
                'Invalid login security configuration.'
            );
        }
    }

    public static function normalizeIp(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException('Invalid client IP.');
        }

        $binary = inet_pton($ip);

        // Treat IPv4-mapped IPv6 as the original IPv4.
        if (
            strlen($binary) === 16
            && substr($binary, 0, 12)
                === str_repeat("\0", 10) . "\xff\xff"
        ) {
            $binary = substr($binary, 12);
        }

        return inet_ntop($binary);
    }

    private function load(string $ip): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT failures, window_started_at, blocked_until
             FROM login_ip_limits
             WHERE ip = ?'
        );

        $stmt->execute([$ip]);

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    private function transaction(callable $callback): mixed
    {
        $this->pdo->exec('BEGIN IMMEDIATE');

        try {
            $result = $callback();

            $this->pdo->exec('COMMIT');

            return $result;
        } catch (Throwable $error) {
            $this->pdo->exec('ROLLBACK');

            throw $error;
        }
    }

    public function blockedUntil(
        string $ip,
        ?int $now = null
    ): int {
        $now ??= time();

        $row = $this->load(self::normalizeIp($ip));

        $until = (int) ($row['blocked_until'] ?? 0);

        return $until > $now ? $until : 0;
    }

    public function recordFailure(
        string $ip,
        ?int $now = null,
        ?AccountThrottle $accounts = null,
        ?string $login = null
    ): array {
        if (($accounts === null) !== ($login === null)) throw new RuntimeException('Invalid account throttle context');
        $ip = self::normalizeIp($ip);
        $now ??= time();

        return $this->transaction(
            function () use ($ip, $now, $accounts, $login): array {
                $row = $this->load($ip);

                if (
                    $row !== null
                    && (int) $row['blocked_until'] > $now
                ) {
                    return [
                        'failures' => (int) $row['failures'],
                        'remaining' => 0,
                        'blocked_until' => (int) $row['blocked_until'],
                        'ip_ban_created' => false,
                    ];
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

                $blockedUntil = $failures >= $this->maxFailures
                    ? $now + $this->ban
                    : 0;

                $stmt = $this->pdo->prepare(
                    'INSERT INTO login_ip_limits
                        (ip, failures, window_started_at,
                         blocked_until, updated_at)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT(ip) DO UPDATE SET
                        failures = excluded.failures,
                        window_started_at = excluded.window_started_at,
                        blocked_until = excluded.blocked_until,
                        updated_at = excluded.updated_at'
                );

                $stmt->execute([
                    $ip,
                    $failures,
                    $started,
                    $blockedUntil,
                    $now,
                ]);

                if ($accounts !== null) $accounts->recordFailure($login, $now, $this->pdo);
                return [
                    'failures' => $failures,
                    'remaining' => max(
                        0,
                        $this->maxFailures - $failures
                    ),
                    'blocked_until' => $blockedUntil,
                    'ip_ban_created' => $blockedUntil > 0,
                ];
            }
        );
    }

    public function acceptSuccess(
        string $ip,
        ?int $now = null
    ): bool {
        $ip = self::normalizeIp($ip);
        $now ??= time();

        return $this->transaction(
            function () use ($ip, $now): bool {
                $row = $this->load($ip);

                if (
                    $row !== null
                    && (int) $row['blocked_until'] > $now
                ) {
                    return false;
                }

                $stmt = $this->pdo->prepare(
                    'DELETE FROM login_ip_limits WHERE ip = ?'
                );

                $stmt->execute([$ip]);

                return true;
            }
        );
    }
}
