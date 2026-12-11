<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use PDO;
use RuntimeException;
use Throwable;
use ServiceDesk\Security\RecoveryCodes;
use ServiceDesk\Security\SecretCipher;
use ServiceDesk\Security\Totp;

final readonly class TwoFactorService
{
    public function __construct(
        private PDO $pdo,
        private SecretCipher $cipher
    ) {
    }

    private function transaction(callable $callback): mixed
    {
        $this->pdo->exec('BEGIN IMMEDIATE');

        try {
            $result = $callback();

            $this->pdo->exec('COMMIT');

            return $result;

        } catch (Throwable $error) {
            $this->pdo->exec('ROLLBACK');

            throw $error;
        }
    }

    private function state(
        int $userId,
        int $authVersion
    ): ?array {
        $stmt = $this->pdo->prepare(
            'SELECT u.id, u.auth_version,
                    t.secret_ciphertext, t.last_used_step
             FROM users u
             LEFT JOIN user_totp t ON t.user_id = u.id
             WHERE u.id = ?
               AND u.auth_version = ?
               AND u.is_active = 1'
        );

        $stmt->execute([$userId, $authVersion]);

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    public function isEnabled(
        int $userId,
        int $authVersion
    ): ?bool {
        $state = $this->state($userId, $authVersion);

        if ($state === null) {
            return null;
        }

        return $state['secret_ciphertext'] !== null;
    }

    public function remainingCodes(
        int $userId,
        int $authVersion
    ): ?int {
        $stmt = $this->pdo->prepare(
            'SELECT (
                SELECT count(*)
                FROM user_recovery_codes r
                WHERE r.user_id = u.id
                  AND r.used_at IS NULL
             )
             FROM users u
             JOIN user_totp t ON t.user_id = u.id
             WHERE u.id = ?
               AND u.auth_version = ?
               AND u.is_active = 1'
        );

        $stmt->execute([$userId, $authVersion]);

        $count = $stmt->fetchColumn();

        return $count === false ? null : (int) $count;
    }

    public function enroll(
        int $userId,
        int $authVersion,
        string $secret,
        string $code,
        ?int $now = null
    ): ?array {
        return $this->transaction(
            function () use (
                $userId,
                $authVersion,
                $secret,
                $code,
                $now
            ): ?array {
                $now ??= time();

                $state = $this->state(
                    $userId,
                    $authVersion
                );

                if (
                    $state === null
                    || $state['secret_ciphertext'] !== null
                ) {
                    return null;
                }

                $step = Totp::matchStep(
                    $secret,
                    $code,
                    $now
                );

                if ($step === null) {
                    return null;
                }

                $encrypted = $this->cipher->encrypt(
                    $secret,
                    $userId
                );

                $stmt = $this->pdo->prepare(
                    'INSERT INTO user_totp (
                        user_id,
                        secret_ciphertext,
                        last_used_step,
                        enabled_at
                     ) VALUES (?, ?, ?, ?)'
                );

                $stmt->execute([
                    $userId,
                    $encrypted,
                    $step,
                    $now,
                ]);

                $codes = RecoveryCodes::generate();

                $insert = $this->pdo->prepare(
                    'INSERT INTO user_recovery_codes (
                        user_id,
                        code_hash,
                        created_at
                     ) VALUES (?, ?, ?)'
                );

                foreach ($codes as $recoveryCode) {
                    $insert->execute([
                        $userId,
                        RecoveryCodes::digest($recoveryCode),
                        $now,
                    ]);
                }

                $update = $this->pdo->prepare(
                    'UPDATE users
                     SET auth_version = auth_version + 1,
                         updated_at = ?
                     WHERE id = ?
                       AND auth_version = ?
                       AND is_active = 1'
                );

                $update->execute([
                    $now,
                    $userId,
                    $authVersion,
                ]);

                if ($update->rowCount() !== 1) {
                    throw new RuntimeException(
                        'Cannot update user security state.'
                    );
                }

                return [
                    'auth_version' => $authVersion + 1,
                    'recovery_codes' => $codes,
                ];
            }
        );
    }

    public function verify(
        int $userId,
        int $authVersion,
        string $code,
        ?int $now = null
    ): bool {
        return $this->transaction(
            fn(): bool => $this->verifyLocked(
                $userId,
                $authVersion,
                $code,
                $now ?? time()
            )
        );
    }

    private function verifyLocked(
        int $userId,
        int $authVersion,
        string $code,
        int $now
    ): bool {
        $code = trim($code);

        $isTotp = preg_match(
            '/\A[0-9]{6}\z/',
            $code
        ) === 1;

        $digest = $isTotp
            ? null
            : RecoveryCodes::digest($code);

        if (!$isTotp && $digest === null) {
            return false;
        }

        $state = $this->state(
            $userId, $authVersion
        );

        if (
            $state === null
            || $state['secret_ciphertext'] === null
        ) {
            return false;
        }

        if (!$isTotp) {
            return $this->consumeRecoveryCode(
                $userId, $digest, $now
            );
        }

        $secret = $this->cipher->decrypt(
            $state['secret_ciphertext'],
            $userId
        );

        $step = Totp::matchStep(
            $secret,
            $code,
            $now,
            (int) $state['last_used_step']
        );

        if ($step === null) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            'UPDATE user_totp
             SET last_used_step = ?
             WHERE user_id = ?
               AND last_used_step < ?'
        );

        $stmt->execute([
            $step,
            $userId,
            $step,
        ]);

        return $stmt->rowCount() === 1;
    }

    private function changeLocked(
        int $userId,
        int $authVersion,
        string $action,
        int $now
    ): array {
        $codes = [];

        if ($action === 'disable') {
            $stmt = $this->pdo->prepare(
                'DELETE FROM user_totp WHERE user_id = ?'
            );

            $stmt->execute([$userId]);

            if ($stmt->rowCount() !== 1) {
                throw new RuntimeException(
                    'Cannot remove TOTP registration.'
                );
            }

        } elseif ($action === 'regenerate') {
            $delete = $this->pdo->prepare(
                'DELETE FROM user_recovery_codes
                 WHERE user_id = ?'
            );

            $delete->execute([$userId]);

            $codes = RecoveryCodes::generate();

            $insert = $this->pdo->prepare(
                'INSERT INTO user_recovery_codes (
                    user_id, code_hash, created_at
                 ) VALUES (?, ?, ?)'
            );

            foreach ($codes as $code) {
                $insert->execute([
                    $userId,
                    RecoveryCodes::digest($code),
                    $now,
                ]);
            }

        } else {
            throw new RuntimeException(
                'Invalid TOTP maintenance action.'
            );
        }

        $update = $this->pdo->prepare(
            'UPDATE users
             SET auth_version = auth_version + 1,
                 updated_at = ?
             WHERE id = ?
               AND auth_version = ?
               AND is_active = 1'
        );

        $update->execute([
            $now,
            $userId,
            $authVersion,
        ]);

        if ($update->rowCount() !== 1) {
            throw new RuntimeException(
                'Cannot revoke previous sessions.'
            );
        }

        return [
            'auth_version' => $authVersion + 1,
            'recovery_codes' => $codes,
        ];
    }

    public function maintain(
        int $userId,
        int $authVersion,
        string $code,
        string $action,
        ?int $now = null
    ): ?array {
        if (!in_array($action, [
            'disable',
            'regenerate',
        ], true)) {
            throw new RuntimeException(
                'Invalid TOTP maintenance action.'
            );
        }

        return $this->transaction(
            function () use (
                $userId,
                $authVersion,
                $code,
                $action,
                $now
            ): ?array {
                $now ??= time();

                if (!$this->verifyLocked(
                    $userId,
                    $authVersion,
                    $code,
                    $now
                )) {
                    return null;
                }

                return $this->changeLocked(
                    $userId,
                    $authVersion,
                    $action,
                    $now
                );
            }
        );
    }

    public function forceReset(
        int $userId,
        int $authVersion,
        ?int $now = null
    ): ?array {
        if (PHP_SAPI !== 'cli') {
            throw new RuntimeException(
                'Forced TOTP reset is CLI-only.'
            );
        }

        return $this->transaction(
            function () use (
                $userId,
                $authVersion,
                $now
            ): ?array {
                $state = $this->state(
                    $userId,
                    $authVersion
                );

                if (
                    $state === null
                    || $state['secret_ciphertext'] === null
                ) {
                    return null;
                }

                return $this->changeLocked(
                    $userId,
                    $authVersion,
                    'disable',
                    $now ?? time()
                );
            }
        );
    }

    private function consumeRecoveryCode(
        int $userId,
        string $digest,
        int $now
    ): bool {
        $stmt = $this->pdo->prepare(
            'UPDATE user_recovery_codes
             SET used_at = ?
             WHERE user_id = ?
               AND code_hash = ?
               AND used_at IS NULL
               AND created_at <= ?'
        );

        $stmt->execute([
            $now,
            $userId,
            $digest,
            $now,
        ]);

        return $stmt->rowCount() === 1;
    }
}
