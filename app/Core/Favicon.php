<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

final class Favicon
{
    public static function response(array $config): Response
    {
        $custom = $config['favicon_png_base64'] ?? null;
        $png = is_string($custom) && strlen($custom) <= 349528
            ? base64_decode($custom, true) : false;
        if ($png !== false && self::valid($png)) {
            $body = $png;
        } else {
            $body = file_get_contents(APP_ROOT . '/resources/favicon.png');
            if ($body === false || !self::valid($body)) {
                throw new \RuntimeException('Default favicon unavailable.');
            }
        }
        return new Response(200, $body, [
            'Content-Type' => 'image/png',
            'Content-Length' => (string) strlen($body),
            'Cache-Control' => 'private, max-age=300',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    public static function valid(string $png): bool
    {
        if (strlen($png) > 262144 || !str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
            return false;
        }
        $info = @getimagesizefromstring($png);
        return is_array($info) && $info[2] === IMAGETYPE_PNG
            && $info[0] === $info[1] && $info[0] >= 16 && $info[0] <= 256;
    }
}
