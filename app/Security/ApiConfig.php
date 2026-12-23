<?php
declare(strict_types=1);
namespace ServiceDesk\Security;

/** Root-owned upper bound for API access. The web admin cannot broaden it. */
final class ApiConfig
{
    public static function validate(array $config): array
    {
        $a = $config['api'] ?? null;
        if (!is_array($a) || !is_bool($a['enabled'] ?? null)
            || !is_bool($a['skip_trusted_networks'] ?? null)
            || !is_array($a['allowed_hosts'] ?? null) || !array_is_list($a['allowed_hosts'])
            || !is_array($a['allowed_networks'] ?? null) || !array_is_list($a['allowed_networks'])
            || count($a['allowed_hosts']) > 64 || count($a['allowed_networks']) > 64) {
            throw new \RuntimeException('Invalid API configuration');
        }
        foreach ($a['allowed_hosts'] as $host) {
            if (!is_string($host) || strlen($host) > 253
                || !preg_match('/\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z/', $host)
                || !in_array($host, $config['allowed_hosts'] ?? [], true)) {
                throw new \RuntimeException('Invalid API allowed host');
            }
        }
        foreach ($a['allowed_networks'] as $cidr) {
            if (!is_string($cidr) || strlen($cidr)>64 || substr_count($cidr,'/')!==1) {
                throw new \RuntimeException('Invalid API network');
            }
            [$ip,$prefix]=explode('/',$cidr,2);
            if (filter_var($ip,FILTER_VALIDATE_IP)===false || !ctype_digit($prefix)
                || strlen($prefix)>3 || (int)$prefix<1 || !ApiAccess::contains($ip,$cidr)) {
                throw new \RuntimeException('Invalid API network');
            }
        }
        if ($a['enabled'] && (($config['require_https'] ?? null)!==true || !$a['allowed_hosts'] || !$a['allowed_networks'])) {
            throw new \RuntimeException('API requires HTTPS and explicit host/network allowlists');
        }
        return $a;
    }

    public static function policy(array $config): TwoFactorPolicy
    {
        $a=self::validate($config);
        $p=$config['two_factor'];
        if (!$a['skip_trusted_networks']) $p['skip_trusted_networks']=false;
        return new TwoFactorPolicy($p);
    }

    public static function fingerprint(array $config): string
    {
        return hash('sha256',json_encode([self::validate($config),$config['two_factor']],JSON_THROW_ON_ERROR));
    }
}
