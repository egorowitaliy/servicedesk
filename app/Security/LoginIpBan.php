<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use PDO;

final readonly class LoginIpBan
{
    public function __construct(private PDO $pdo)
    {
    }

    public function blockedUntil(string $ip, ?int $now = null): int
    {
        $ip = LoginThrottle::normalizeIp($ip);
        $now ??= time();

        $stmt = $this->pdo->prepare(
            "SELECT COALESCE(MAX(blocked_until), 0)
             FROM (
                 SELECT blocked_until FROM login_ip_limits WHERE ip = ?
                 UNION ALL
                 SELECT blocked_until FROM two_factor_limits
                 WHERE scope = 'ip' AND subject = ?
             ) WHERE blocked_until > ?"
        );

        $stmt->execute([$ip, $ip, $now]);

        return (int) $stmt->fetchColumn();
    }
}
