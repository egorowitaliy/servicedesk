<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use ServiceDesk\Security\AuthLog;
use ServiceDesk\Security\LoginAttemptLock;
use ServiceDesk\Security\LoginThrottle;
use ServiceDesk\Security\TwoFactorThrottle;
use ServiceDesk\Security\ProfileFactorThrottle;

final readonly class SecondFactorAttempt
{
    public function __construct(
        private TwoFactorService $service,
        private TwoFactorThrottle|ProfileFactorThrottle $throttle,
        private LoginAttemptLock $lock,
        private AuthLog $log
    ) {
    }

    public function blockedUntil(
        string $ip,
        int $userId
    ): int {
        return $this->throttle->blockedUntil(
            $ip, $userId
        );
    }

    public function enroll(
        string $ip,
        int $userId,
        int $authVersion,
        string $secret,
        string $code,
        ?int $now = null
    ): array {
        $ip = LoginThrottle::normalizeIp($ip);

        $result = $this->lock->run(
            $ip,
            fn() => $this->lock->runAccount(
                (string) $userId,
                function () use (
                    $ip,
                    $userId,
                    $authVersion,
                    $secret,
                    $code,
                    $now
                ): array {
                    $now ??= time();

                    $until = $this->throttle->blockedUntil(
                        $ip, $userId, $now
                    );

                    if ($until > 0) {
                        return [
                            'status' => 'blocked',
                            'blocked_until' => $until,
                        ];
                    }

                    if ($this->service->isEnabled(
                        $userId, $authVersion
                    ) !== false) {
                        return ['status' => 'expired'];
                    }

                    $enrollment = $this->service->enroll(
                        $userId,
                        $authVersion,
                        $secret,
                        trim($code),
                        $now
                    );

                    if ($enrollment !== null) {
                        $this->throttle->clearAfterSuccess(
                            $userId, $now
                        );

                        $this->log->write(
                            'TOTP_ENROLLED', $ip
                        );

                        return ['status' => 'ok']
                            + $enrollment;
                    }

                    $ipBanCreated = false;
                    if ($this->throttle instanceof TwoFactorThrottle) {
                        $failure = $this->throttle->recordFailureDetails(
                            $ip, $userId, $now
                        );
                        $until = $failure['blocked_until'];
                        $ipBanCreated = $failure['ip_ban_created'];
                    } else {
                        $until = $this->throttle->recordFailure(
                            $ip, $userId, $now
                        );
                    }

                    $this->log->write(($this->throttle instanceof ProfileFactorThrottle ? 'PROFILE_TOTP_FAILED' : 'TOTP_FAILED'), $ip);

                    if ($until > 0) {
                        $this->log->write(
                            ($this->throttle instanceof ProfileFactorThrottle ? 'PROFILE_TOTP_BLOCKED' : 'TOTP_BLOCKED'), $ip
                        );

                        return [
                            'status' => 'blocked',
                            'blocked_until' => $until,
                            'ip_ban_created' => $ipBanCreated,
                        ];
                    }

                    return ['status' => 'invalid'];
                }
            )
        );

        return $result ?? [
            'status' => 'busy',
            'retry_after' => 1,
        ];
    }

    public function maintain(
        string $ip,
        int $userId,
        int $authVersion,
        string $code,
        string $action,
        ?int $now = null
    ): array {
        if (!in_array($action, ['disable', 'regenerate'], true)) {
            throw new \InvalidArgumentException(
                'Invalid TOTP maintenance action.'
            );
        }

        $ip = LoginThrottle::normalizeIp($ip);

        $result = $this->lock->run(
            $ip,
            fn() => $this->lock->runAccount(
                (string) $userId,
                function () use (
                    $ip,
                    $userId,
                    $authVersion,
                    $code,
                    $action,
                    $now
                ): array {
                    $now ??= time();

                    $until = $this->throttle->blockedUntil(
                        $ip, $userId, $now
                    );

                    if ($until > 0) {
                        return [
                            'status' => 'blocked',
                            'blocked_until' => $until,
                        ];
                    }

                    if ($this->service->isEnabled(
                        $userId, $authVersion
                    ) !== true) {
                        return ['status' => 'expired'];
                    }

                    $changed = $this->service->maintain(
                        $userId,
                        $authVersion,
                        $code,
                        $action,
                        $now
                    );

                    if ($changed !== null) {
                        $this->throttle->clearAfterSuccess(
                            $userId, $now
                        );

                        $this->log->write(
                            $action === 'disable'
                                ? 'TOTP_DISABLED'
                                : 'TOTP_RECOVERY_REGENERATED',
                            $ip
                        );

                        return ['status' => 'ok'] + $changed;
                    }

                    $until = $this->throttle->recordFailure(
                        $ip, $userId, $now
                    );

                    $this->log->write(($this->throttle instanceof ProfileFactorThrottle ? 'PROFILE_TOTP_FAILED' : 'TOTP_FAILED'), $ip);

                    if ($until > 0) {
                        $this->log->write(($this->throttle instanceof ProfileFactorThrottle ? 'PROFILE_TOTP_BLOCKED' : 'TOTP_BLOCKED'), $ip);

                        return [
                            'status' => 'blocked',
                            'blocked_until' => $until,
                        ];
                    }

                    return ['status' => 'invalid'];
                }
            )
        );

        return $result ?? [
            'status' => 'busy',
            'retry_after' => 1,
        ];
    }

    public function verify(
        string $ip,
        int $userId,
        int $authVersion,
        string $code,
        ?int $now = null
    ): array {
        $ip = LoginThrottle::normalizeIp($ip);

        $result = $this->lock->run(
            $ip,
            fn() => $this->lock->runAccount(
                (string) $userId,
                function () use (
                    $ip,
                    $userId,
                    $authVersion,
                    $code,
                    $now
                ): array {
                    $now ??= time();

                    $until = $this->throttle->blockedUntil(
                        $ip, $userId, $now
                    );

                    if ($until > 0) {
                        return [
                            'status' => 'blocked',
                            'blocked_until' => $until,
                        ];
                    }

                    if ($this->service->isEnabled(
                        $userId, $authVersion
                    ) !== true) {
                        return ['status' => 'expired'];
                    }

                    if ($this->service->verify(
                        $userId,
                        $authVersion,
                        $code,
                        $now
                    )) {
                        $this->throttle->clearAfterSuccess(
                            $userId, $now
                        );

                        $this->log->write(
                            'TOTP_SUCCESS', $ip
                        );

                        return ['status' => 'ok'];
                    }

                    $ipBanCreated = false;

                    if ($this->throttle instanceof TwoFactorThrottle) {
                        $failure = $this->throttle->recordFailureDetails(
                            $ip, $userId, $now
                        );

                        $until = $failure['blocked_until'];
                        $ipBanCreated = $failure['ip_ban_created'];
                    } else {
                        $until = $this->throttle->recordFailure(
                            $ip, $userId, $now
                        );
                    }

                    $this->log->write(
                        ($this->throttle instanceof ProfileFactorThrottle ? 'PROFILE_TOTP_FAILED' : 'TOTP_FAILED'), $ip
                    );

                    if ($until > 0) {
                        $this->log->write(
                            ($this->throttle instanceof ProfileFactorThrottle ? 'PROFILE_TOTP_BLOCKED' : 'TOTP_BLOCKED'), $ip
                        );

                        return [
                            'status' => 'blocked',
                            'blocked_until' => $until,
                            'ip_ban_created' => $ipBanCreated,
                        ];
                    }

                    return ['status' => 'invalid'];
                }
            )
        );

        return $result ?? [
            'status' => 'busy',
            'retry_after' => 1,
        ];
    }
}
