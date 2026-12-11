<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use RuntimeException;

final readonly class LoginAttemptLock
{
    public function __construct(
        private string $directory
    ) {
        if (!is_dir($directory)) {
            throw new RuntimeException(
                'Login lock directory is missing.'
            );
        }
    }

    public function run(
        string $ip,
        callable $callback
    ): mixed {
        return $this->runKey(
            'login',
            LoginThrottle::normalizeIp($ip),
            $callback
        );
    }

    public function runAccount(
        string $login,
        callable $callback
    ): mixed {
        return $this->runKey(
            'account',
            strtolower($login),
            $callback
        );
    }

    private function runKey(
        string $scope,
        string $key,
        callable $callback
    ): mixed {
        $bucket = substr(hash('sha256', $key), 0, 2);

        $path = $this->directory
            . '/' . $scope . '-' . $bucket . '.lock';

        $handle = fopen($path, 'c');

        if ($handle === false) {
            throw new RuntimeException(
                'Cannot open login lock.'
            );
        }

        try {
            $wouldBlock = 0;

            if (!flock(
                $handle,
                LOCK_EX | LOCK_NB,
                $wouldBlock
            )) {
                if ($wouldBlock === 1) {
                    return null;
                }

                throw new RuntimeException(
                    'Cannot acquire login lock.'
                );
            }

            return $callback();

        } finally {
            fclose($handle);
        }
    }
}
