<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use ServiceDesk\Core\Request;

final class ApiAccess
{
    public static function allowed(
        Request $request,
        array $config
    ): bool {
        if (($config['enabled'] ?? false) !== true) {
            return false;
        }

        if (!$request->secure) {
            return false;
        }

        if (!in_array(
            $request->host,
            $config['allowed_hosts'] ?? [],
            true
        )) {
            return false;
        }

        foreach (
            $config['allowed_networks'] ?? []
            as $network
        ) {
            if (self::contains($request->ip, $network)) {
                return true;
            }
        }

        return false;
    }

    public static function contains(
        string $ip,
        string $cidr
    ): bool {
        if (!str_contains($cidr, '/')) {
            return false;
        }

        [$network, $prefix] = explode('/', $cidr, 2);

        if (!ctype_digit($prefix)) {
            return false;
        }

        $addressBinary = inet_pton($ip);
        $networkBinary = inet_pton($network);

        if (
            $addressBinary === false
            || $networkBinary === false
            || strlen($addressBinary) !== strlen($networkBinary)
        ) {
            return false;
        }

        $bits = (int) $prefix;
        $maximum = strlen($addressBinary) * 8;

        if ($bits > $maximum) {
            return false;
        }

        $bytes = intdiv($bits, 8);
        $remainder = $bits % 8;

        if (
            substr($addressBinary, 0, $bytes)
            !== substr($networkBinary, 0, $bytes)
        ) {
            return false;
        }

        if ($remainder === 0) {
            return true;
        }

        $mask = (0xff << (8 - $remainder)) & 0xff;

        return (
            ord($addressBinary[$bytes]) & $mask
        ) === (
            ord($networkBinary[$bytes]) & $mask
        );
    }
}
