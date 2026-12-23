<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use RuntimeException;

final readonly class Session
{
    private int $idleTimeout;
    private int $absoluteTimeout;

    public function __construct(array $config)
    {
        $this->idleTimeout = (int) $config['idle_timeout'];
        $this->absoluteTimeout = (int) $config['absolute_timeout'];

        if (
            $this->idleTimeout < 60
            || $this->absoluteTimeout < $this->idleTimeout
            || $this->absoluteTimeout > 604800
        ) {
            throw new RuntimeException(
                'Invalid session configuration.'
            );
        }
    }

    public function start(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        if (headers_sent()) {
            throw new RuntimeException(
                'Cannot start session after sending headers.'
            );
        }

        if (!session_start([
            'use_strict_mode' => 1,
            'use_only_cookies' => 1,
            'use_trans_sid' => 0,
            'use_cookies' => 1,
            'cookie_lifetime' => 0,
            'cookie_path' => '/',
            'cookie_domain' => '',
            'cookie_secure' => 1,
            'cookie_httponly' => 1,
            'cookie_samesite' => 'Lax',
            'gc_maxlifetime' => max(
                86400,
                $this->absoluteTimeout
            ),
            'cache_limiter' => '',
        ])) {
            throw new RuntimeException(
                'Cannot start session.'
            );
        }

        $now = time();

        $started = $_SESSION['_sd_started'] ?? null;
        $lastSeen = $_SESSION['_sd_last_seen'] ?? null;

        $valid = is_int($started)
            && is_int($lastSeen)
            && $started <= $lastSeen
            && $lastSeen <= $now
            && ($now - $lastSeen) < $this->idleTimeout
            && ($now - $started) < $this->absoluteTimeout;

        if (!$valid) {
            if ($_SESSION !== []) {
                $this->regenerate();
            }

            $_SESSION = [
                '_sd_started' => $now,
                '_sd_last_seen' => $now,
            ];
        }
    }

    public function touch(): void
    {
        $this->start();
        $_SESSION['_sd_last_seen'] = time();
    }

    private function regenerate(): void
    {
        if (!session_regenerate_id(true)) {
            throw new RuntimeException(
                'Cannot regenerate session identifier.'
            );
        }
    }

    public function login(
        int $userId,
        int $authVersion,
        bool $preserveLifetime = false,
        ?string $kerberosGeneration = null
    ): void {
        if ($userId < 1 || $authVersion < 1) {
            throw new RuntimeException(
                'Invalid user identity.'
            );
        }

        $this->start();
        $now = time();
        $started = $now;

        if ($preserveLifetime) {
            if (($_SESSION['user_id'] ?? null) !== $userId) {
                throw new RuntimeException('Cannot preserve unrelated session.');
            }
            $started = $_SESSION['_sd_started'];
            $kerberosGeneration = $_SESSION['kerberos_generation'] ?? null;
        }

        $this->regenerate();

        $_SESSION = [
            '_sd_started' => $started,
            '_sd_last_seen' => $now,
            'user_id' => $userId,
            'auth_version' => $authVersion,
        ];
        if ($kerberosGeneration !== null) $_SESSION['kerberos_generation']=$kerberosGeneration;
    }

    public function identity(): ?array
    {
        $this->start();

        $userId = $_SESSION['user_id'] ?? null;
        $authVersion = $_SESSION['auth_version'] ?? null;

        if (
            !is_int($userId)
            || $userId < 1
            || !is_int($authVersion)
            || $authVersion < 1
        ) {
            return null;
        }

        return [
            'user_id' => $userId,
            'auth_version' => $authVersion,
        ] + (array_key_exists('kerberos_generation',$_SESSION)?['kerberos_generation'=>$_SESSION['kerberos_generation']]:[]);
    }

    /** Compare the stable user/version pair without discarding SSO provenance. */
    public function matchesIdentity(int $id, int $version): bool
    {
        $identity = $this->identity();
        return $identity !== null && $identity['user_id'] === $id
            && $identity['auth_version'] === $version;
    }

    public function logout(): void
    {
        $this->start();

        $_SESSION = [];

        if (!session_destroy()) {
            throw new RuntimeException(
                'Cannot destroy session.'
            );
        }

        if (!setcookie(session_name(), '', [
            'expires' => time() - 3600,
            'path' => '/',
            'domain' => '',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ])) {
            throw new RuntimeException(
                'Cannot expire session cookie.'
            );
        }

        session_id('');
    }

    public function close(): void
    {
        if (
            session_status() === PHP_SESSION_ACTIVE
            && !session_write_close()
        ) {
            throw new RuntimeException(
                'Cannot save session.'
            );
        }
    }
}
