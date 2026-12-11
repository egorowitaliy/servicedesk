<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use RuntimeException;

final readonly class RecoveryFlash
{
    private const KEY = '_sd_recovery_flash';

    public function __construct(private Session $session, private string $key)
    {
        if (strlen($key) !== 32) {
            throw new RuntimeException('Invalid recovery flash key.');
        }
    }

    private function context(int $id, int $version, string $host): string
    {
        return 'ServiceDesk:recovery-flash:v1:' . $id . ':' . $version
            . ':' . strtolower($host) . ':' . session_id();
    }

    public function put(int $id, int $version, string $host, array $codes): void
    {
        $this->session->start();
        if ($this->session->identity() !== ['user_id' => $id, 'auth_version' => $version]) {
            throw new RuntimeException('Invalid recovery flash identity.');
        }
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $payload = json_encode(['expires' => time() + 300, 'codes' => $codes], JSON_THROW_ON_ERROR);
        $_SESSION[self::KEY] = base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $payload, $this->context($id, $version, $host), $nonce, $this->key
        ));
    }

    public function take(int $id, int $version, string $host): ?array
    {
        $this->session->start();
        $value = $_SESSION[self::KEY] ?? null;
        unset($_SESSION[self::KEY]);
        if (!is_string($value) || $this->session->identity() !== ['user_id' => $id, 'auth_version' => $version]) {
            return null;
        }
        $binary = base64_decode($value, true);
        $length = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if ($binary === false || strlen($binary) < $length + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            return null;
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($binary, $length), $this->context($id, $version, $host), substr($binary, 0, $length), $this->key
        );
        if ($plain === false) {
            return null;
        }
        $data = json_decode($plain, true, 8);
        if (!is_array($data) || !is_int($data['expires'] ?? null) || $data['expires'] <= time()
            || !is_array($data['codes'] ?? null) || count($data['codes']) !== RecoveryCodes::COUNT) {
            return null;
        }
        foreach ($data['codes'] as $code) {
            if (!is_string($code) || RecoveryCodes::digest($code) === null) {
                return null;
            }
        }
        return $data['codes'];
    }
}
