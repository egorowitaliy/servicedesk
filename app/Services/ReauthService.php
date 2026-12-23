<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use PDO;
use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\AuthLog;
use ServiceDesk\Security\LoginAttemptLock;

final readonly class ReauthService
{
    private const MAX_FAILURES = 5;
    private const WINDOW = 900;
    private const BAN = 300;

    public function __construct(
        private PDO $pdo,
        private UserRepository $users,
        private LoginAttemptLock $lock,
        private AuthLog $log,
        private int $maxPasswordBytes = 256,
        private ?AdIdentityService $ad = null
    ) {
    }

    public function verify(
        array $user,
        string $password,
        string $ip,
        ?int $now = null
    ): array {
        $id = (int) $user['id'];
        $version = (int) $user['auth_version'];

        $result = $this->lock->runAccount(
            'reauth-' . $id,
            function () use (
                $id, $version, $user, $password, $ip, $now
            ): array {
                $now ??= time();

                $fresh = $this->users->findForLogin(
                    $user['login']
                );

                if (
                    $fresh === null
                    || (int) $fresh['id'] !== $id
                    || (int) $fresh['auth_version'] !== $version
                    || (int) $fresh['is_active'] !== 1
                ) {
                    return ['status' => 'expired'];
                }

                $stmt = $this->pdo->prepare(
                    'SELECT failures, window_started_at, blocked_until
                     FROM reauth_limits WHERE user_id = ?'
                );

                $stmt->execute([$id]);
                $row = $stmt->fetch();

                if (
                    $row !== false
                    && (int) $row['blocked_until'] > $now
                ) {
                    return [
                        'status' => 'blocked',
                        'blocked_until' => (int) $row['blocked_until'],
                    ];
                }

                $valid = $password !== ''
                    && strlen($password) <= $this->maxPasswordBytes
                    && !str_contains($password, "\0")
                    && preg_match('//u', $password) === 1
                    && password_verify(
                        $password,
                        $fresh['password_hash']
                    );

                if ($fresh['password_hash']===AdIdentityService::NO_LOCAL_PASSWORD || $this->ad?->mapping($id)!==null) {
                    try {$valid=$this->ad!==null&&$this->ad->reauthenticate($id,$password,$version);}
                    catch(AdUnavailable){return ['status'=>'busy','retry_after'=>1];}
                }

                if ($valid) {
                    $stmt = $this->pdo->prepare(
                        'DELETE FROM reauth_limits WHERE user_id = ?'
                    );

                    $stmt->execute([$id]);

                    $this->log->write('REAUTH_SUCCESS', $ip);

                    return [
                        'status' => 'ok',
                        'user_id' => $id,
                        'auth_version' => $version,
                    ];
                }

                if (
                    $row === false
                    || (int) $row['blocked_until'] > 0
                    || $now >= (int) $row['window_started_at']
                        + self::WINDOW
                ) {
                    $failures = 1;
                    $started = $now;
                } else {
                    $failures = (int) $row['failures'] + 1;
                    $started = (int) $row['window_started_at'];
                }

                $until = $failures >= self::MAX_FAILURES
                    ? $now + self::BAN
                    : 0;

                $stmt = $this->pdo->prepare(
                    'INSERT INTO reauth_limits (
                        user_id, failures,
                        window_started_at, blocked_until
                     ) VALUES (?, ?, ?, ?)
                     ON CONFLICT(user_id) DO UPDATE SET
                        failures = excluded.failures,
                        window_started_at = excluded.window_started_at,
                        blocked_until = excluded.blocked_until'
                );

                $stmt->execute([
                    $id, $failures, $started, $until,
                ]);

                $this->log->write('REAUTH_FAILED', $ip);

                if ($until > 0) {
                    $this->log->write('REAUTH_BLOCKED', $ip);

                    return [
                        'status' => 'blocked',
                        'blocked_until' => $until,
                    ];
                }

                return ['status' => 'invalid'];
            }
        );

        return $result ?? [
            'status' => 'busy',
            'retry_after' => 1,
        ];
    }
}
