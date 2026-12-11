<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

final readonly class Csrf
{
    public function __construct(
        private Session $session
    ) {
    }

    public function token(): string
    {
        $this->session->start();

        $token = $_SESSION['_sd_csrf'] ?? null;

        if (
            !is_string($token)
            || strlen($token) !== 64
        ) {
            $token = bin2hex(random_bytes(32));

            $_SESSION['_sd_csrf'] = $token;
        }

        return $token;
    }

    public function valid(mixed $provided): bool
    {
        $this->session->start();

        $expected = $_SESSION['_sd_csrf'] ?? null;

        if (
            !is_string($provided)
            || strlen($provided) !== 64
            || !is_string($expected)
            || strlen($expected) !== 64
        ) {
            return false;
        }

        return hash_equals($expected, $provided);
    }
}
