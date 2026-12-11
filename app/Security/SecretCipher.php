<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use RuntimeException;

final readonly class SecretCipher
{
    public function __construct(
        private string $key
    ) {
        if (
            strlen($key)
            !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES
        ) {
            throw new RuntimeException(
                'Invalid encryption key length.'
            );
        }
    }

    public static function fromFile(string $path): self
    {
        if (!is_file($path) || !is_readable($path)) {
            throw new RuntimeException(
                'Encryption key is unavailable.'
            );
        }

        $key = file_get_contents($path);

        if ($key === false) {
            throw new RuntimeException(
                'Cannot read encryption key.'
            );
        }

        return new self($key);
    }

    private function context(int $userId): string
    {
        if ($userId < 1) {
            throw new RuntimeException('Invalid user ID.');
        }

        return 'ServiceDesk:totp:v1:user:' . $userId;
    }

    public function encrypt(
        string $secret,
        int $userId
    ): string {
        if (
            preg_match('/\A[A-Z2-7]{32}\z/', $secret) !== 1
        ) {
            throw new RuntimeException('Invalid TOTP secret.');
        }

        $nonce = random_bytes(
            SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES
        );

        $ciphertext =
            sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $secret,
                $this->context($userId),
                $nonce,
                $this->key
            );

        return 'v1:' . base64_encode(
            $nonce . $ciphertext
        );
    }

    public function decrypt(
        string $stored,
        int $userId
    ): string {
        if (!str_starts_with($stored, 'v1:')) {
            throw new RuntimeException(
                'Unsupported ciphertext version.'
            );
        }

        $binary = base64_decode(
            substr($stored, 3),
            true
        );

        $nonceLength =
            SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;

        $expectedLength = $nonceLength
            + 32
            + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;

        if (
            $binary === false
            || strlen($binary) !== $expectedLength
        ) {
            throw new RuntimeException(
                'Invalid encrypted secret.'
            );
        }

        $secret =
            sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
                substr($binary, $nonceLength),
                $this->context($userId),
                substr($binary, 0, $nonceLength),
                $this->key
            );

        if (
            $secret === false
            || preg_match('/\A[A-Z2-7]{32}\z/', $secret) !== 1
        ) {
            throw new RuntimeException(
                'Secret authentication failed.'
            );
        }

        return $secret;
    }
}
