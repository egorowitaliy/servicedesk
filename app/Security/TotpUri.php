<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use InvalidArgumentException;
use ServiceDesk\Repositories\UserRepository;

final class TotpUri
{
    public static function normalizeIssuer(string $issuer): string
    {
        $issuer = trim(str_replace(':', ' ', $issuer));
        if ($issuer === '' || preg_match('/[\x00-\x1f\x7f]/', $issuer)) {
            throw new InvalidArgumentException(
                'Invalid TOTP provisioning parameters.'
            );
        }
        return $issuer;
    }

    public static function build(
        string $issuer,
        string $login,
        string $secret,
        ?string $directoryRealm = null
    ): string {
        $issuer = self::normalizeIssuer($issuer);

        $validAccount = $directoryRealm === null
            ? UserRepository::validLogin($login)
            : AdConfig::validQualifiedLogin($login, $directoryRealm);

        if (
            !$validAccount
            || preg_match('/\A[A-Z2-7]{32}\z/', $secret) !== 1
        ) {
            throw new InvalidArgumentException(
                'Invalid TOTP provisioning parameters.'
            );
        }

        $label = rawurlencode($issuer)
            . ':'
            . rawurlencode($login);

        $query = http_build_query([
            'secret' => $secret,
            'issuer' => $issuer,
            'algorithm' => 'SHA1',
            'digits' => 6,
            'period' => Totp::PERIOD,
        ], '', '&', PHP_QUERY_RFC3986);

        return 'otpauth://totp/' . $label . '?' . $query;
    }
}
