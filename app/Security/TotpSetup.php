<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

final readonly class TotpSetup
{
    private const KEY = '_sd_totp_setup';

    public function __construct(
        private Session $session,
        private SecretCipher $cipher
    ) {
    }

    public function begin(
        int $userId,
        int $authVersion,
        string $host,
        string $ip,
        int $timeout
    ): void {
        $this->session->start();

        $now = time();

        $_SESSION[self::KEY] = [
            'user_id' => $userId,
            'auth_version' => $authVersion,
            'host' => strtolower($host),
            'ip' => LoginThrottle::normalizeIp($ip),
            'issued_at' => $now,
            'expires_at' => $now + $timeout,
            'ciphertext' => $this->cipher->encrypt(
                Totp::generateSecret(),
                $userId
            ),
        ];
    }

    public function secret(
        int $userId,
        int $authVersion,
        string $host,
        string $ip,
        ?int $now = null
    ): ?string {
        $this->session->start();

        $now ??= time();
        $state = $_SESSION[self::KEY] ?? null;

        if (
            !is_array($state)
            || ($state['user_id'] ?? null) !== $userId
            || ($state['auth_version'] ?? null) !== $authVersion
            || ($state['host'] ?? null) !== strtolower($host)
            || ($state['ip'] ?? null)
                !== LoginThrottle::normalizeIp($ip)
            || !is_int($state['issued_at'] ?? null)
            || !is_int($state['expires_at'] ?? null)
            || $state['issued_at'] > $now
            || $state['expires_at'] <= $now
            || !is_string($state['ciphertext'] ?? null)
        ) {
            $this->cancel();

            return null;
        }

        return $this->cipher->decrypt(
            $state['ciphertext'],
            $userId
        );
    }

    public function cancel(): void
    {
        $this->session->start();

        unset($_SESSION[self::KEY]);
    }
}
