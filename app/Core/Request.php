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

    /** Only an explicit top-level browser navigation from outside the web is eligible.
     * Missing or ambiguous Fetch Metadata is a manual-login fallback, never proof of identity.
     */
    public function isDirectSsoNavigation(array $server): bool
    {
        return $this->method === 'GET'
            && $this->path === '/login'
            && $this->secure
            && ($server['QUERY_STRING'] ?? null) === 'sso=1'
            && ($server['HTTP_SEC_FETCH_SITE'] ?? null) === 'none'
            && ($server['HTTP_SEC_FETCH_MODE'] ?? null) === 'navigate'
            && ($server['HTTP_SEC_FETCH_DEST'] ?? null) === 'document'
            && ($server['HTTP_SEC_FETCH_USER'] ?? null) === '?1'
            && !isset($server['HTTP_REFERER'])
            && !isset($server['HTTP_SEC_PURPOSE'])
            && !isset($server['HTTP_PURPOSE']);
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
