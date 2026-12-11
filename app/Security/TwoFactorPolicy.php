<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use RuntimeException;

final readonly class TwoFactorPolicy
{
    private const ROLES = [
        'user',
        'operator',
        'admin',
    ];

    private string $mode;
    private array $requiredRoles;
    private bool $skipTrustedNetworks;
    private array $trustedNetworks;
    private int $challengeTimeout;

    public function __construct(array $config)
    {
        $mode = $config['mode'] ?? null;
        $roles = $config['required_roles'] ?? null;
        $skip = $config['skip_trusted_networks'] ?? null;
        $networks = $config['trusted_networks'] ?? null;
        $timeout = $config['challenge_timeout'] ?? null;

        if (
            !in_array($mode, [
                'disabled',
                'optional',
                'required',
            ], true)
            || !is_array($roles)
            || !array_is_list($roles)
            || !is_bool($skip)
            || !is_array($networks)
            || !array_is_list($networks)
            || !is_int($timeout)
            || $timeout < 60
            || $timeout > 900
        ) {
            throw new RuntimeException(
                'Invalid two-factor configuration.'
            );
        }

        foreach ($roles as $role) {
            if (!in_array($role, self::ROLES, true)) {
                throw new RuntimeException(
                    'Invalid two-factor role.'
                );
            }
        }

        if ($mode === 'required' && $roles === []) {
            throw new RuntimeException(
                'Required mode needs at least one role.'
            );
        }

        foreach ($networks as $network) {
            if (
                !is_string($network)
                || !self::validNetwork($network)
            ) {
                throw new RuntimeException(
                    'Invalid trusted network.'
                );
            }
        }

        $this->mode = $mode;
        $this->requiredRoles = $roles;
        $this->skipTrustedNetworks = $skip;
        $this->trustedNetworks = $networks;
        $this->challengeTimeout = $timeout;
    }

    private static function validNetwork(
        string $network
    ): bool {
        $parts = explode('/', $network);

        if (count($parts) !== 2) {
            return false;
        }

        [$address, $prefix] = $parts;

        if (
            filter_var(
                $address,
                FILTER_VALIDATE_IP
            ) === false
            || !ctype_digit($prefix)
            || strlen($prefix) > 3
        ) {
            return false;
        }

        $binary = inet_pton($address);
        $bits = strlen($binary) * 8;
        $length = (int) $prefix;

        // Reject catch-all networks.
        if ($length < 1 || $length > $bits) {
            return false;
        }

        // Use native IPv4 CIDR instead of mapped IPv6.
        if (
            strlen($binary) === 16
            && substr($binary, 0, 12)
                === str_repeat("\0", 10) . "\xff\xff"
        ) {
            return false;
        }

        return true;
    }

    public function allowsDisable(string $role): bool
    {
        if (!in_array($role, self::ROLES, true)) {
            throw new RuntimeException('Invalid user role.');
        }

        return $this->mode !== 'disabled'
            && !(
                $this->mode === 'required'
                && in_array($role, $this->requiredRoles, true)
            );
    }

    public function allowsEnrollment(): bool
    {
        return $this->mode !== 'disabled';
    }

    public function challengeTimeout(): int
    {
        return $this->challengeTimeout;
    }

    public function isTrusted(string $ip): bool
    {
        $ip = LoginThrottle::normalizeIp($ip);

        if (!$this->skipTrustedNetworks) {
            return false;
        }

        foreach ($this->trustedNetworks as $network) {
            if (ApiAccess::contains($ip, $network)) {
                return true;
            }
        }

        return false;
    }

    public function decision(
        string $role,
        bool $enrolled,
        string $ip
    ): string {
        if (!in_array($role, self::ROLES, true)) {
            throw new RuntimeException('Invalid user role.');
        }

        $ip = LoginThrottle::normalizeIp($ip);

        if ($this->mode === 'disabled') {
            return 'password_only';
        }

        $required = $this->mode === 'required'
            && in_array(
                $role,
                $this->requiredRoles,
                true
            );

        if (!$enrolled && !$required) {
            return 'password_only';
        }

        if ($this->isTrusted($ip)) {
            return 'trusted_network';
        }

        return $enrolled
            ? 'challenge'
            : 'enroll';
    }
}
