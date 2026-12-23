<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use InvalidArgumentException;
use RuntimeException;

final readonly class PendingAuth
{
    private const KEY = '_sd_pending_auth';

    public function __construct(
        private Session $session,
        private TwoFactorPolicy $policy
    ) {
    }

    private function regenerate(): void
    {
        if (!session_regenerate_id(true)) {
            throw new RuntimeException(
                'Cannot regenerate session ID.'
            );
        }
    }

    public function begin(
        int $userId,
        int $authVersion,
        string $purpose,
        string $host,
        string $ip,
        ?string $kerberosGeneration = null
    ): void {
        if (
            $userId < 1
            || $authVersion < 1
            || !in_array($purpose, [
                'challenge',
                'enroll',
            ], true)
            || $host === ''
            || strlen($host) > 255
            || preg_match('/[\x00-\x20\x7f]/', $host)
        ) {
            throw new InvalidArgumentException(
                'Invalid pending authentication.'
            );
        }

        $ip = LoginThrottle::normalizeIp($ip);

        $this->session->start();
        $this->regenerate();

        $now = time();

        // No authenticated identity at this stage.
        $_SESSION = [
            '_sd_started' => $now,
            '_sd_last_seen' => $now,

            self::KEY => [
                'user_id' => $userId,
                'auth_version' => $authVersion,
                'purpose' => $purpose,
                'host' => strtolower($host),
                'ip' => $ip,
                'issued_at' => $now,
                'expires_at' => $now
                    + $this->policy->challengeTimeout(),
            ],
        ];
        if ($kerberosGeneration!==null) $_SESSION[self::KEY]['kerberos_generation']=$kerberosGeneration;
    }

    public function current(
        string $host,
        string $ip,
        ?int $now = null
    ): ?array {
        $this->session->start();

        if (!array_key_exists(self::KEY, $_SESSION)) {
            return null;
        }

        $now ??= time();
        $ip = LoginThrottle::normalizeIp($ip);

        $state = $_SESSION[self::KEY];

        if (
            !is_array($state)
            || !is_int($state['user_id'] ?? null)
            || $state['user_id'] < 1
            || !is_int($state['auth_version'] ?? null)
            || $state['auth_version'] < 1
            || !is_int($state['issued_at'] ?? null)
            || !is_int($state['expires_at'] ?? null)
            || !in_array($state['purpose'] ?? null, [
                'challenge',
                'enroll',
            ], true)
            || $state['issued_at'] > $now
            || $state['expires_at'] <= $now
            || $state['expires_at'] - $state['issued_at']
                > $this->policy->challengeTimeout()
            || ($state['host'] ?? null) !== strtolower($host)
            || ($state['ip'] ?? null) !== $ip
        ) {
            $this->cancel();

            return null;
        }

        return $state;
    }

    // A pending login must not be cancelled by an invalid CSRF token.
    public function hasState(): bool
    {
        $this->session->start();

        return array_key_exists(self::KEY, $_SESSION);
    }

    public function cancel(): void
    {
        $this->session->start();

        if (array_key_exists(self::KEY, $_SESSION)) {
            unset(
                $_SESSION[self::KEY],
                $_SESSION['_sd_csrf'],
                $_SESSION['_sd_totp_setup']
            );

            $this->regenerate();
        }
    }
}
