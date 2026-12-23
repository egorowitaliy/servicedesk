<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use InvalidArgumentException;
use ServiceDesk\Core\RequestId;

final readonly class AuthLog
{
    public function __construct(
        private string $path
    ) {
    }

    public function write(
        string $event,
        string $ip,
        ?int $userId = null
    ): void {
        if (!in_array($event, [
            'LOGIN_FAILED',
            'LOGIN_BLOCKED',
            'LOGIN_SUCCESS',
            'API_LOGIN_SUCCESS',
            'API_LOGOUT',
            'PASSWORD_ACCEPTED',
            'KERBEROS_ACCEPTED',
            'REAUTH_SUCCESS',
            'REAUTH_FAILED',
            'REAUTH_BLOCKED',
            'TOTP_FAILED',
            'TOTP_BLOCKED',
            'PROFILE_TOTP_FAILED',
            'PROFILE_TOTP_BLOCKED',
            'TOTP_SUCCESS',
            'TOTP_ENROLLED',
            'TOTP_DISABLED',
            'TOTP_RECOVERY_REGENERATED',
            'PROFILE_UPDATED',
            'PASSWORD_CHANGED',
            'REGISTRATION_SUCCESS',
            'REGISTRATION_FAILED',
        ], true)) {
            throw new InvalidArgumentException(
                'Unknown authentication event.'
            );
        }

        $ip = LoginThrottle::normalizeIp($ip);

        $line = sprintf(
            "%s %s ip=%s%s request_id=%s\n",
            gmdate('Y-m-d\TH:i:s\Z'),
            $event,
            $ip,
            $userId === null ? '' : ' user_id=' . $userId,
            RequestId::current()
        );

        $written = file_put_contents(
            $this->path,
            $line,
            FILE_APPEND | LOCK_EX
        );

        if ($written !== strlen($line)) {
            error_log(
                '[ServiceDesk] Cannot write auth log: '
                . trim($line)
            );
        }
    }
}
