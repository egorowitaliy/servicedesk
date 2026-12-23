<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use RuntimeException;

final readonly class SessionTrust
{
    private const KEY = '_sd_session_trust';

    public function __construct(
        private Session $session,
        private TwoFactorPolicy $policy
    ) {
    }

    private function matches(
        string $method,
        string $role,
        bool $enrolled,
        string $ip
    ): bool {
        $decision = $this->policy->decision(
            $role,
            $enrolled,
            $ip
        );

        return match ($method) {
            'password' =>
                $decision === 'password_only',

            'trusted_network' =>
                $decision === 'trusted_network',

            'two_factor' =>
                $enrolled && $decision !== 'enroll',

            default => false,
        };
    }

    public function establish(
        int $userId,
        int $authVersion,
        string $role,
        bool $enrolled,
        string $method,
        string $host,
        string $ip,
        bool $preserveLifetime = false,
        ?string $kerberosGeneration = null
    ): void {
        if (
            $host === ''
            || strlen($host) > 255
            || preg_match('/[\x00-\x20\x7f]/', $host)
            || !$this->matches(
                $method,
                $role,
                $enrolled,
                $ip
            )
        ) {
            throw new RuntimeException(
                'Authentication level is not permitted.'
            );
        }

        $this->session->login(
            $userId,
            $authVersion,
            $preserveLifetime,
            $kerberosGeneration
        );

        $_SESSION[self::KEY] = [
            'user_id' => $userId,
            'auth_version' => $authVersion,
            'method' => $method,
            'host' => strtolower($host),
            'authenticated_at' => time(),
        ];
    }

    public function permits(
        array $user,
        bool $enrolled,
        string $host,
        string $ip
    ): bool {
        $identity = $this->session->identity();

        if ($identity === null) {
            return false;
        }

        $state = $_SESSION[self::KEY] ?? null;

        if (
            !is_array($state)
            || !is_string($state['method'] ?? null)
            || ($state['host'] ?? null) !== strtolower($host)
            || ($state['user_id'] ?? null)
                !== $identity['user_id']
            || ($state['auth_version'] ?? null)
                !== $identity['auth_version']
            || (int) $user['id']
                !== $identity['user_id']
            || (int) $user['auth_version']
                !== $identity['auth_version']
        ) {
            return false;
        }

        return $this->matches(
            $state['method'],
            $user['role'],
            $enrolled,
            $ip
        );
    }
}
