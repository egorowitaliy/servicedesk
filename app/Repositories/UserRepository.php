<?php

declare(strict_types=1);

namespace ServiceDesk\Repositories;

use PDO;

final readonly class UserRepository
{
    public function __construct(
        private PDO $pdo
    ) {
    }

    public static function validLogin(string $login): bool
    {
        return preg_match(
            '/\A[a-zA-Z0-9._-]{3,64}\z/',
            $login
        ) === 1;
    }

    public function findForLogin(string $login): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT id, login, password_hash,
                    full_name, role, is_active,
                    auth_version, must_change_password
             FROM users
             WHERE login = ?
             LIMIT 1'
        );

        $stmt->execute([$login]);

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    public function findIdentity(
        int $id,
        int $authVersion
    ): ?array {
        $stmt = $this->pdo->prepare(
            'SELECT id, login, full_name, role,
                    department, office, phone,
                    email, theme, auth_version,
                    must_change_password
             FROM users
             WHERE id = ?
               AND auth_version = ?
               AND is_active = 1'
        );

        $stmt->execute([$id, $authVersion]);

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    public function recordLogin(
        array $user,
        string $newHash
    ): bool {
        $stmt = $this->pdo->prepare(
            'UPDATE users
             SET updated_at = CASE
                    WHEN password_hash <> ? THEN ?
                    ELSE updated_at
                 END,
                 password_hash = ?
             WHERE id = ?
               AND is_active = 1
               AND auth_version = ?
               AND password_hash = ?'
        );

        $stmt->execute([
            $newHash,
            time(),
            $newHash,
            $user['id'],
            $user['auth_version'],
            $user['password_hash'],
        ]);

        return $stmt->rowCount() === 1;
    }

    public static function profileStamp(array $row, bool $includeTheme = true): string
    {
        $keys = ['id','auth_version','full_name','department','office','phone','email'];
        if ($includeTheme) $keys[] = 'theme';
        return hash('sha256', json_encode(array_map(static fn($key) => (string)$row[$key], $keys), JSON_THROW_ON_ERROR));
    }

    public function updateProfile(int $id, int $version, array $fields, string $stamp): string
    {
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $current = $this->findIdentity($id, $version);
            if ($current === null || (int)$current['must_change_password'] !== 0) {
                $this->pdo->exec('COMMIT');
                return 'expired';
            }
            if (!hash_equals(self::profileStamp($current), $stamp)) {
                $this->pdo->exec('COMMIT');
                return 'conflict';
            }
            $stmt = $this->pdo->prepare(
                'UPDATE users SET full_name = ?, department = ?, office = ?, phone = ?, email = ?,
                    theme = ?, updated_at = ?
                 WHERE id = ? AND auth_version = ? AND is_active = 1
                   AND must_change_password = 0'
            );
            $stmt->execute([
                $fields['full_name'], $fields['department'], $fields['office'], $fields['phone'],
                $fields['email'], $fields['theme'], time(), $id, $version,
            ]);
            if ($stmt->rowCount() !== 1) throw new \RuntimeException('Profile update failed');
            $this->pdo->exec('COMMIT');
            return 'ok';
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
    }

    public function changePassword(int $id, int $version, string $hash): bool
    {
        // The version predicate prevents a concurrent reset/role change from
        // being overwritten by a previously verified password.
        $stmt = $this->pdo->prepare(
            'UPDATE users SET password_hash = ?, must_change_password = 0,
                auth_version = auth_version + 1, updated_at = ?
             WHERE id = ? AND auth_version = ? AND is_active = 1'
        );
        $stmt->execute([$hash, time(), $id, $version]);
        return $stmt->rowCount() === 1;
    }

    public function completeLogin(
        int $userId,
        int $authVersion
    ): bool {
        $stmt = $this->pdo->prepare(
            'UPDATE users
             SET last_login_at = ?
             WHERE id = ?
               AND auth_version = ?
               AND is_active = 1'
        );

        $stmt->execute([
            time(),
            $userId,
            $authVersion,
        ]);

        return $stmt->rowCount() === 1;
    }
}
