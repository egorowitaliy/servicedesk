<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use PDO;
use RuntimeException;
use Throwable;
use ServiceDesk\Repositories\UserRepository;

final readonly class AccountThrottle
{
    private int $limit;
    private int $window;
    private int $ban;

    public function __construct(
        private PDO $pdo,
        array $config
    ) {
        $this->limit = (int) $config['account_max_failures'];
        $this->window = (int) $config['account_window_seconds'];
        $this->ban = (int) $config['account_ban_seconds'];

        if (
            $this->limit < 3 || $this->limit > 100
            || $this->window < 60 || $this->window > 86400
            || $this->ban < 60 || $this->ban > 3600
        ) {
            throw new RuntimeException(
                'Invalid account throttle configuration.'
            );
        }
    }

    private function key(string $login): string
    {
        if (!UserRepository::validLogin($login)) {
            throw new RuntimeException('Invalid login.');
        }

        return hash('sha256', strtolower($login));
    }

    private function load(string $key): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT failures, window_started_at, blocked_until
             FROM login_account_limits
             WHERE login_key = ?'
        );

        $stmt->execute([$key]);

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    public function blockedUntil(
        string $login,
        ?int $now = null
    ): int {
        $now ??= time();

        $row = $this->load($this->key($login));

        $until = (int) ($row['blocked_until'] ?? 0);

        return $until > $now ? $until : 0;
    }

    public function recordFailure(
        string $login,
        ?int $now = null,
        ?PDO $within = null
    ): int {
        $key = $this->key($login);

        if ($within !== null && $within !== $this->pdo) throw new RuntimeException('Different throttle connection');
        $own = $within === null;
        if ($own) $this->pdo->exec('BEGIN IMMEDIATE');

        try {
            $now ??= time();

            // Remove stale counters, never active bans.
            $cleanup = $this->pdo->prepare(
                'DELETE FROM login_account_limits
                 WHERE updated_at <= ?
                   AND blocked_until <= ?'
            );

            $cleanup->execute([
                $now - $this->window,
                $now,
            ]);

            $row = $this->load($key);

            if (
                $row !== null
                && (int) $row['blocked_until'] > $now
            ) {
                $until = (int) $row['blocked_until'];

                if ($own) $this->pdo->exec('COMMIT');

                return $until;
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
                'INSERT INTO login_account_limits
                    (login_key, failures, window_started_at,
                     blocked_until, updated_at)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT(login_key) DO UPDATE SET
                    failures = excluded.failures,
                    window_started_at = excluded.window_started_at,
                    blocked_until = excluded.blocked_until,
                    updated_at = excluded.updated_at'
            );

            $stmt->execute([
                $key,
                $failures,
                $started,
                $until,
                $now,
            ]);

            if ($own) $this->pdo->exec('COMMIT');

            return $until;

        } catch (Throwable $error) {
            if ($own) $this->pdo->exec('ROLLBACK');

            throw $error;
        }
    }

    public function clear(string $login): void
    {
        $stmt = $this->pdo->prepare(
            'DELETE FROM login_account_limits
             WHERE login_key = ?'
        );

        $stmt->execute([$this->key($login)]);
    }
}
