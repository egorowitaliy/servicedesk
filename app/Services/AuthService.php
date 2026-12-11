<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\AccountThrottle;
use ServiceDesk\Security\AuthLog;
use ServiceDesk\Security\LoginAttemptLock;
use ServiceDesk\Security\LoginThrottle;
use ServiceDesk\Security\Passwords;

final readonly class AuthService
{
    public function __construct(
        private UserRepository $users,
        private Passwords $passwords,
        private LoginThrottle $throttle,
        private LoginAttemptLock $lock,
        private AuthLog $log,
        private AccountThrottle $accountThrottle
    ) {
    }

    private function busy(): array
    {
        return [
            'status' => 'busy',
            'retry_after' => 1,
        ];
    }

    public function authenticate(
        string $ip,
        string $login,
        string $password
    ): array {
        $ip = LoginThrottle::normalizeIp($ip);
        $login = strtolower(trim($login));

        try {
        $result = $this->lock->run(
            $ip,
            function () use ($ip, $login, $password): array {
                $until = $this->throttle->blockedUntil($ip);

                if ($until > 0) {
                    return [
                        'status' => 'blocked',
                        'blocked_until' => $until,
                    ];
                }

                if (!UserRepository::validLogin($login)) {
                    $this->passwords->burnDummy($password);

                    return $this->failure($ip);
                }

                return $this->lock->runAccount(
                    $login,
                    fn(): array => $this->attempt(
                        $ip,
                        $login,
                        $password
                    )
                ) ?? $this->busy();
            }
        );

        return $result ?? $this->busy();
        } catch (\PDOException $e) {
            if (in_array(((int)($e->errorInfo[1]??0))&255,[5,6],true)) return $this->busy();
            throw $e;
        }
    }

    private function attempt(
        string $ip,
        string $login,
        string $password
    ): array {
        if ($this->accountThrottle->blockedUntil($login) > 0) {
            // Do not disclose account lockout or extend it.
            return $this->failure($ip);
        }

        $user = $this->users->findForLogin($login);

        if ($user === null) {
            $this->passwords->burnDummy($password);
            return $this->failure($ip, $login);
        }
        $hash = $user['password_hash'];

        $verified = $this->passwords->verify(
            $password,
            $hash
        );

        if (
            !$verified
            || (int) $user['is_active'] !== 1
        ) {
            return $this->failure($ip, $login);
        }

        $newHash = $hash;

        if (
            $this->passwords->needsRehash($hash)
            && $this->passwords->acceptable($password)
        ) {
            $newHash = $this->passwords->hash($password);
        }

        if (!$this->users->recordLogin($user, $newHash)) {
            return $this->failure($ip, $login);
        }

        if (!$this->throttle->acceptSuccess($ip)) {
            return [
                'status' => 'blocked',
                'blocked_until' =>
                    $this->throttle->blockedUntil($ip),
            ];
        }

        $this->accountThrottle->clear($login);

        $this->log->write('PASSWORD_ACCEPTED', $ip);

        return [
            'status' => 'ok',
            'user_id' => (int) $user['id'],
            'auth_version' => (int) $user['auth_version'],
        ];
    }

    private function failure(
        string $ip,
        ?string $login = null
    ): array {
        $state = $this->throttle->recordFailure($ip, null, $login===null ? null : $this->accountThrottle, $login);

        $this->log->write('LOGIN_FAILED', $ip);

        if ($state['blocked_until'] > 0) {
            $this->log->write('LOGIN_BLOCKED', $ip);

            return [
                'status' => 'blocked',
                'blocked_until' => $state['blocked_until'],
                'ip_ban_created' => $state['ip_ban_created'],
            ];
        }

        return [
            'status' => 'invalid',
            'remaining' => $state['remaining'],
        ];
    }

    public function blockedUntil(string $ip): int
    {
        return $this->throttle->blockedUntil($ip);
    }

    public function currentUser(?array $identity): ?array
    {
        if ($identity === null) {
            return null;
        }

        return $this->users->findIdentity(
            $identity['user_id'],
            $identity['auth_version']
        );
    }
}
