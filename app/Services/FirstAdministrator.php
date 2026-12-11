<?php

declare(strict_types=1);
namespace ServiceDesk\Services;

use PDO;
use RuntimeException;
use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\Passwords;
use Throwable;

/** Shared first-administrator invariant for the CLI and web installer. */
final class FirstAdministrator
{
    public static function identity(string $login, string $fullName): array
    {
        $login = strtolower(trim($login));
        $fullName = trim($fullName);
        if (!UserRepository::validLogin($login)) {
            throw new \InvalidArgumentException('Invalid login.');
        }
        if (!mb_check_encoding($fullName, 'UTF-8') || mb_strlen($fullName, 'UTF-8') < 1
            || mb_strlen($fullName, 'UTF-8') > 200 || preg_match('/[\x00-\x1f\x7f]/', $fullName)) {
            throw new \InvalidArgumentException('Invalid full name.');
        }
        return [$login, $fullName];
    }

    public static function create(PDO $pdo, Passwords $passwords, string $login, string $fullName, string $password): int
    {
        [$login, $fullName] = self::identity($login, $fullName);
        $hash = $passwords->hash($password);
        $pdo->exec('BEGIN IMMEDIATE');
        try {
            if ((int)$pdo->query("SELECT count(*) FROM users WHERE role = 'admin'")->fetchColumn() !== 0) {
                throw new RuntimeException('An administrator already exists.');
            }
            $stmt = $pdo->prepare("INSERT INTO users (login, full_name, password_hash, role, is_active, created_at, updated_at) VALUES (?, ?, ?, 'admin', 1, ?, ?)");
            $now = time();
            $stmt->execute([$login, $fullName, $hash, $now, $now]);
            $id = (int)$pdo->lastInsertId();
            $pdo->exec('COMMIT');
            return $id;
        } catch (Throwable $error) {
            $pdo->exec('ROLLBACK');
            throw $error;
        }
    }
}
