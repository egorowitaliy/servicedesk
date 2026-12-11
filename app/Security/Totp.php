<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use InvalidArgumentException;

final class Totp
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public const PERIOD = 30;

    public static function generateSecret(): string
    {
        $secret = '';
        $buffer = 0;
        $bits = 0;

        foreach (str_split(random_bytes(20)) as $byte) {
            $buffer = ($buffer << 8) | ord($byte);
            $bits += 8;

            while ($bits >= 5) {
                $bits -= 5;

                $secret .= self::ALPHABET[
                    ($buffer >> $bits) & 31
                ];
            }

            $buffer &= (1 << $bits) - 1;
        }

        return $secret;
    }

    private static function decode(string $secret): string
    {
        if (preg_match('/\A[A-Z2-7]{32}\z/', $secret) !== 1) {
            throw new InvalidArgumentException(
                'Invalid TOTP secret.'
            );
        }

        $binary = '';
        $buffer = 0;
        $bits = 0;

        foreach (str_split($secret) as $char) {
            $buffer = ($buffer << 5)
                | strpos(self::ALPHABET, $char);

            $bits += 5;

            if ($bits >= 8) {
                $bits -= 8;

                $binary .= chr(
                    ($buffer >> $bits) & 255
                );

                $buffer &= (1 << $bits) - 1;
            }
        }

        return $binary;
    }

    private static function code(
        string $binary,
        int $step
    ): string {
        $mac = hash_hmac(
            'sha1',
            pack('J', $step),
            $binary,
            true
        );

        $offset = ord($mac[19]) & 15;

        $value = unpack(
            'N',
            substr($mac, $offset, 4)
        )[1] & 0x7fffffff;

        return sprintf(
            '%06d',
            $value % 1000000
        );
    }

    public static function matchStep(
        string $secret,
        string $code,
        ?int $now = null,
        int $lastUsedStep = -1
    ): ?int {
        $now ??= time();

        if ($now < 0 || PHP_INT_SIZE < 8) {
            throw new InvalidArgumentException(
                'Invalid TOTP environment.'
            );
        }

        if (preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            return null;
        }

        $binary = self::decode($secret);
        $step = intdiv($now, self::PERIOD);

        foreach ([$step, $step - 1, $step + 1] as $candidate) {
            if (
                $candidate < 0
                || $candidate <= $lastUsedStep
            ) {
                continue;
            }

            if (hash_equals(
                self::code($binary, $candidate),
                $code
            )) {
                return $candidate;
            }
        }

        return null;
    }
}
