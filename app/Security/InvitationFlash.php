<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use ServiceDesk\Services\InvitationService;

final readonly class InvitationFlash
{
    private const KEY = '_sd_invitation_flash';

    public function __construct(private Session $session, private string $key)
    {
        if (strlen($key) !== 32) throw new \RuntimeException('Invalid invitation flash key');
    }

    private function matches(array $actor): bool
    {
        return $this->session->identity() === ['user_id' => (int)$actor['id'], 'auth_version' => (int)$actor['auth_version']];
    }

    private function context(array $actor, string $host): string
    {
        return 'ServiceDesk:invitation-flash:v1:' . $actor['id'] . ':' . $actor['auth_version'] . ':' . $host . ':' . session_id();
    }

    public function put(array $actor, string $host, int $id, string $token): void
    {
        $this->session->start();
        if (!$this->matches($actor) || $id < 1 || !InvitationService::validToken($token)) throw new \RuntimeException('Invalid invitation flash state');
        $nonce = random_bytes(24);
        $_SESSION[self::KEY] = base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(json_encode(['id' => $id, 'token' => $token, 'expires' => time() + 300], JSON_THROW_ON_ERROR), $this->context($actor, $host), $nonce, $this->key));
    }

    public function take(array $actor, string $host, ?int $id): ?string
    {
        $this->session->start();
        $state = $_SESSION[self::KEY] ?? null;
        unset($_SESSION[self::KEY]);
        if (!is_string($state) || !$this->matches($actor)) return null;
        $binary = base64_decode($state, true);
        if ($binary === false || strlen($binary) < 40) return null;
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($binary, 24), $this->context($actor, $host), substr($binary, 0, 24), $this->key);
        if ($plain === false) return null;
        $data = json_decode($plain, true, 8);
        if (!is_array($data) || ($data['id'] ?? null) !== $id || ($data['expires'] ?? 0) <= time() || !InvitationService::validToken($data['token'] ?? null)) return null;
        return $data['token'];
    }
}
