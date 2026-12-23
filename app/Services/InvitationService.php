<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use PDO;
use PDOException;
use Throwable;
use ServiceDesk\Core\RequestId;
use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\Passwords;
use ServiceDesk\Security\LoginThrottle;

final readonly class InvitationService
{
    public function __construct(private PDO $pdo, private Passwords $passwords, private array $limits = ['max_attempts' => 10, 'window_seconds' => 900])
    {
        if (!is_int($limits['max_attempts'] ?? null) || $limits['max_attempts'] < 1 || $limits['max_attempts'] > 100
            || !is_int($limits['window_seconds'] ?? null) || $limits['window_seconds'] < 60 || $limits['window_seconds'] > 86400) {
            throw new \RuntimeException('Invalid registration limit configuration');
        }
    }

    public const DEFAULT_MAX_DAYS = 30;
    public const MAX_DAYS = 3650;
    public const MAX_DAYS_KEY = 'invitations.max_days';

    public static function readMaxDays(PDO $pdo): int
    {
        $stmt = $pdo->prepare('SELECT value_json FROM settings WHERE key = ?');
        $stmt->execute([self::MAX_DAYS_KEY]);
        $raw = $stmt->fetchColumn();
        if ($raw === false) return self::DEFAULT_MAX_DAYS;
        try { $days = json_decode((string)$raw, true, 16, JSON_THROW_ON_ERROR); }
        catch (\JsonException) { throw new \RuntimeException('Invalid invitation lifetime setting'); }
        if (!is_int($days) || $days < 1 || $days > self::MAX_DAYS) {
            throw new \RuntimeException('Invalid invitation lifetime setting');
        }
        return $days;
    }

    private function one(string $sql, array $params): ?array
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    private function transaction(callable $fn, bool $write = true): array
    {
        $started = false;
        try {
            $this->pdo->exec($write ? 'BEGIN IMMEDIATE' : 'BEGIN');
            $started = true;
            $result = $fn();
            $this->pdo->exec('COMMIT');
            return $result;
        } catch (Throwable $e) {
            if ($started) $this->pdo->exec('ROLLBACK');
            if ($e instanceof PDOException && in_array(((int)($e->errorInfo[1] ?? 0)) & 255, [5, 6], true)) return ['status' => 'busy'];
            throw $e;
        }
    }

    private function allowed(array $actor): bool
    {
        return $this->one("SELECT id FROM users WHERE id = ? AND auth_version = ? AND role = 'admin' AND is_active = 1 AND must_change_password = 0", [(int)$actor['id'], (int)$actor['auth_version']]) !== null;
    }

    private function log(array $actor, string $action, int $id, array $details, int $now): void
    {
        $stmt = $this->pdo->prepare("INSERT INTO audit_log (actor_id, action, target_type, target_id, safe_details, created_at, request_id) VALUES (?, ?, 'invitation', ?, ?, ?, ?)");
        $stmt->execute([(int)$actor['id'], $action, $id, json_encode($details, JSON_THROW_ON_ERROR), $now, RequestId::current()]);
    }

    public function listing(array $actor, int $page, ?int $id): array
    {
        return $this->transaction(function () use ($actor, $page, $id): array {
            if (!$this->allowed($actor)) return ['status' => 'forbidden'];
            $pages = max(1, (int)ceil((int)$this->pdo->query('SELECT count(*) FROM invitations')->fetchColumn() / 25));
            $page = max(1, min($page, $pages));
            $sql = 'SELECT i.id, i.created_at, i.expires_at, i.max_uses, i.revoked_at, u.login AS creator, (SELECT count(*) FROM invitation_uses v WHERE v.invitation_id = i.id) AS uses FROM invitations i JOIN users u ON u.id = i.created_by';
            $rows = $this->pdo->query($sql . ' ORDER BY i.id DESC LIMIT 25 OFFSET ' . (($page - 1) * 25))->fetchAll(PDO::FETCH_ASSOC);
            $selected = $id === null ? null : $this->one($sql . ' WHERE i.id = ?', [$id]);
            if ($id !== null && $selected === null) return ['status' => 'missing'];
            $history = [];
            $events = [];
            if ($selected !== null) {
                $stmt = $this->pdo->prepare('SELECT v.user_id, u.login, v.used_at, v.request_id FROM invitation_uses v JOIN users u ON u.id = v.user_id WHERE v.invitation_id = ? ORDER BY v.used_at, v.user_id');
                $stmt->execute([$id]);
                $history = $stmt->fetchAll(PDO::FETCH_ASSOC);
                $stmt = $this->pdo->prepare("SELECT a.action, a.created_at, a.request_id, u.login AS actor FROM audit_log a JOIN users u ON u.id = a.actor_id WHERE a.target_type = 'invitation' AND a.target_id = ? ORDER BY a.id DESC LIMIT 25");
                $stmt->execute([$id]);
                $events = $stmt->fetchAll(PDO::FETCH_ASSOC);
            }
            return ['status' => 'ok', 'max_days' => self::readMaxDays($this->pdo)] + compact('rows', 'selected', 'history', 'events', 'page', 'pages');
        }, false);
    }

    public function mutate(array $actor, array $post, ?int $now = null): array
    {
        $op = $post['operation'] ?? null;
        $hours = $max = $id = $days = $expectedDays = null;
        if ($op === 'create') {
            $hours = AdminUserService::positiveInt($post['hours'] ?? '24');
            $max = AdminUserService::positiveInt($post['max_uses'] ?? '1');
            if ($hours === null || $hours > self::MAX_DAYS * 24 || $max === null || $max > 100) return ['status' => 'invalid'];
        } elseif ($op === 'set_max_days') {
            $days = AdminUserService::positiveInt($post['max_days'] ?? null);
            $expectedDays = AdminUserService::positiveInt($post['expected_max_days'] ?? null);
            if ($days === null || $days > self::MAX_DAYS || $expectedDays === null || $expectedDays > self::MAX_DAYS) return ['status' => 'invalid'];
        } elseif ($op === 'revoke') {
            $id = AdminUserService::positiveInt($post['id'] ?? null);
            if ($id === null) return ['status' => 'invalid'];
        } else return ['status' => 'invalid'];
        return $this->transaction(function () use ($actor, $op, $now, $hours, $max, $id, $days, $expectedDays): array {
            if (!$this->allowed($actor)) return ['status' => 'forbidden'];
            $now ??= time();
            if ($op === 'set_max_days') {
                $old = self::readMaxDays($this->pdo);
                if ($old !== $expectedDays) return ['status' => 'conflict'];
                if ($old === $days) return ['status' => 'ok'];
                $stmt = $this->pdo->prepare('INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at, updated_by=excluded.updated_by');
                $stmt->execute([self::MAX_DAYS_KEY, json_encode($days, JSON_THROW_ON_ERROR), $now, (int)$actor['id']]);
                $stmt = $this->pdo->prepare("INSERT INTO audit_log (actor_id, action, target_type, target_id, safe_details, created_at, request_id) VALUES (?, 'invitation.lifetime', 'settings', 1, ?, ?, ?)");
                $stmt->execute([(int)$actor['id'], json_encode(['target_name' => 'Срок действия приглашений', 'old_max_days' => $old, 'new_max_days' => $days], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), $now, RequestId::current()]);
                return ['status' => 'ok'];
            }
            if ($op === 'create') {
                if ($hours > self::readMaxDays($this->pdo) * 24) return ['status' => 'invalid'];
                $token = bin2hex(random_bytes(32));
                $expires = $now + $hours * 3600;
                $stmt = $this->pdo->prepare('INSERT INTO invitations (token_hash, created_by, created_at, expires_at, max_uses) VALUES (?, ?, ?, ?, ?)');
                $stmt->execute([hash('sha256', $token), (int)$actor['id'], $now, $expires, $max]);
                $id = (int)$this->pdo->lastInsertId();
                $this->log($actor, 'invitation.created', $id, ['expires_at' => $expires, 'max_uses' => $max], $now);
                return ['status' => 'ok', 'id' => $id, 'token' => $token];
            }
            if ($this->one('SELECT id FROM invitations WHERE id = ?', [$id]) === null) return ['status' => 'missing'];
            $stmt = $this->pdo->prepare('UPDATE invitations SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL');
            $stmt->execute([$now, (int)$actor['id'], $id]);
            if ($stmt->rowCount() === 1) $this->log($actor, 'invitation.revoked', $id, [], $now);
            return ['status' => 'ok', 'id' => $id];
        });
    }

    public static function validToken(mixed $token): bool
    {
        return is_string($token) && preg_match('/\A[a-f0-9]{64}\z/', $token) === 1;
    }

    private function usable(string $hash, int $now): ?array
    {
        return $this->one('SELECT i.id FROM invitations i WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ? AND max_uses > (SELECT count(*) FROM invitation_uses v WHERE v.invitation_id = i.id)', [$hash, $now]);
    }

    public function blockedUntil(string $ip, ?int $now = null): int
    {
        $row = $this->one('SELECT blocked_until FROM registration_limits WHERE ip = ?', [LoginThrottle::normalizeIp($ip)]);
        $until = (int)($row['blocked_until'] ?? 0);
        return $until > ($now ?? time()) ? $until : 0;
    }

    private function reserve(string $ip, ?int $now): array
    {
        $ip = LoginThrottle::normalizeIp($ip);
        return $this->transaction(function () use ($ip, $now): array {
            $now ??= time();
            $row = $this->one('SELECT failures, window_started_at, blocked_until FROM registration_limits WHERE ip = ?', [$ip]);
            if ($row && (int)$row['blocked_until'] > $now) return ['status' => 'blocked', 'blocked_until' => (int)$row['blocked_until']];
            $started = (int)($row['window_started_at'] ?? 0);
            $count = (int)($row['failures'] ?? 0);
            if (!$row || $started + $this->limits['window_seconds'] <= $now || $started > $now) { $started = $now; $count = 0; }
            $count++;
            $until = $count >= $this->limits['max_attempts'] ? $started + $this->limits['window_seconds'] : 0;
            $stmt = $this->pdo->prepare('INSERT INTO registration_limits (ip, failures, window_started_at, blocked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET failures=excluded.failures, window_started_at=excluded.window_started_at, blocked_until=excluded.blocked_until');
            $stmt->execute([$ip, $count, $started, $until]);
            // The Nth attempt is permitted; subsequent attempts in this window are blocked.
            return ['status' => 'ok'];
        });
    }

    public function register(string $ip, array $post, ?int $now = null): array
    {
        $limit = $this->reserve($ip, $now);
        if ($limit['status'] !== 'ok') return $limit;
        $token = $post['token'] ?? null;
        if (!self::validToken($token)) return ['status' => 'unavailable'];
        $digest = hash('sha256', $token);
        if ($this->usable($digest, $now ?? time()) === null) return ['status' => 'unavailable'];
        $login = $post['login'] ?? null;
        $name = $post['full_name'] ?? null;
        $password = $post['password'] ?? null;
        $confirm = $post['confirm_password'] ?? null;
        if (!is_string($login) || !is_string($name) || strlen($name) > 800 || preg_match('//u', $name) !== 1 || preg_match('/\p{Cc}/u', $name) === 1) return ['status' => 'invalid'];
        $login = strtolower(trim($login)); $name = trim($name);
        if (!UserRepository::validLogin($login) || $name === '' || mb_strlen($name, 'UTF-8') > 200) return ['status' => 'invalid'];
        $contacts = ProfileService::contacts(array_replace(array_fill_keys(array_keys(ProfileService::CONTACT_LIMITS), ''), array_intersect_key($post, ProfileService::CONTACT_LIMITS), ['theme' => 'system']));
        if ($contacts === null) return ['status' => 'invalid'];
        if (!is_string($password) || !is_string($confirm) || !$this->passwords->acceptable($password) || !hash_equals($password, $confirm)) return ['status' => 'password'];
        $hash = $this->passwords->hash($password);
        return $this->transaction(function () use ($digest, $login, $name, $contacts, $hash, $now): array {
            $now ??= time();
            // Writer lock serializes validation, creation and consumption across all PHP workers.
            $invite = $this->usable($digest, $now);
            if ($invite === null) return ['status' => 'unavailable'];
            if ($this->one('SELECT id FROM users WHERE login = ?', [$login]) !== null) return ['status' => 'duplicate'];
            $stmt = $this->pdo->prepare("INSERT INTO users (login, full_name, password_hash, role, department, office, phone, email, must_change_password, created_at, updated_at) VALUES (?, ?, ?, 'user', ?, ?, ?, ?, 0, ?, ?)");
            $stmt->execute([$login, $name, $hash, $contacts['department'], $contacts['office'], $contacts['phone'], $contacts['email'], $now, $now]);
            $id = (int)$this->pdo->lastInsertId();
            $stmt = $this->pdo->prepare('INSERT INTO invitation_uses (invitation_id, user_id, used_at, request_id) VALUES (?, ?, ?, ?)');
            $stmt->execute([(int)$invite['id'], $id, $now, RequestId::current()]);
            return ['status' => 'ok', 'id' => $id];
        });
    }
}
