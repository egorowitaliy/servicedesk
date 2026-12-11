<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

final class RecoveryCodes
{
    public const COUNT = 10;

    public static function generate(): array
    {
        $codes = [];

        while (count($codes) < self::COUNT) {
            $raw = strtoupper(
                bin2hex(random_bytes(16))
            );

            $code = implode(
                '-',
                str_split($raw, 8)
            );

            if (!in_array($code, $codes, true)) {
                $codes[] = $code;
            }
        }

        return $codes;
    }

    public static function digest(string $code): ?string
    {
        $code = strtoupper(trim($code));

        if (
            preg_match(
                '/\A[A-F0-9]{8}(?:-[A-F0-9]{8}){3}\z/',
                $code
            ) === 1
        ) {
            $code = str_replace('-', '', $code);
        }

        if (
            preg_match('/\A[A-F0-9]{32}\z/', $code) !== 1
        ) {
            return null;
        }

        return hash('sha256', $code);
    }
}
