<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

final readonly class Response
{
    public function __construct(
        public int $status,
        public string $body,
        public array $headers = []
    ) {
    }

    public static function html(
        string $body,
        int $status = 200
    ): self {
        return new self(
            $status,
            $body,
            [
                'Content-Type' => 'text/html; charset=UTF-8',
                'Cache-Control' => 'no-store',
            ]
        );
    }

    public static function json(
        array $data,
        int $status = 200
    ): self {
        return new self(
            $status,
            json_encode(
                $data,
                JSON_UNESCAPED_UNICODE
                | JSON_UNESCAPED_SLASHES
                | JSON_THROW_ON_ERROR
            ),
            [
                'Content-Type' => 'application/json; charset=UTF-8',
                'Cache-Control' => 'no-store',
            ]
        );
    }

    public function withHeader(
        string $name,
        string $value
    ): self {
        return new self(
            $this->status,
            $this->body,
            array_replace(
                $this->headers,
                [$name => $value]
            )
        );
    }

    public function send(bool $headOnly = false): void
    {
        http_response_code($this->status);

        foreach ($this->headers as $name => $value) {
            header($name . ': ' . $value, true);
        }

        // PHP may set 401 for WWW-Authenticate or 302 for Location.
        // The application status is authoritative, including a final Negotiate AP-REP.
        http_response_code($this->status);

        if (!$headOnly) {
            echo $this->body;
        }
    }
}
