<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

final readonly class Request
{
    public function __construct(
        public string $method,
        public string $path,
        public string $host,
        public string $ip,
        public bool $secure
    ) {
    }

    public static function fromServer(array $server): self
    {
        $uri = (string) ($server['REQUEST_URI'] ?? '/');

        $path = explode('?', $uri, 2)[0];

        return new self(
            method: strtoupper(
                (string) ($server['REQUEST_METHOD'] ?? 'GET')
            ),
            path: $path,
            host: strtolower(
                (string) ($server['HTTP_HOST'] ?? '')
            ),
            ip: (string) ($server['REMOTE_ADDR'] ?? ''),
            secure: in_array(
                strtolower((string) ($server['HTTPS'] ?? '')),
                ['on', '1'],
                true
            )
        );
    }

    public function hasValidPath(): bool
    {
        if (
            !preg_match(
                '#\A/[A-Za-z0-9/._~-]*\z#',
                $this->path
            )
        ) {
            return false;
        }

        if (str_contains($this->path, '//')) {
            return false;
        }

        foreach (explode('/', $this->path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return false;
            }
        }

        return true;
    }

    public function isApi(): bool
    {
        return preg_match(
            '#\A/api(?:/|\z)#i',
            $this->path
        ) === 1;
    }
}
