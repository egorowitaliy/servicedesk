<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use PDO;
use PDOException;
use Throwable;
use ServiceDesk\Core\RequestId;
use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\Passwords;

final readonly class AdminUserService
{
    public function __construct(private PDO $pdo, private Passwords $passwords)
    {
    }

    private const FIELDS = 'id, login, full_name, role, is_active, must_change_password, auth_version, department, office, phone, email, last_login_at, (SELECT directory_login FROM ad_identities WHERE user_id=users.id) AS directory_login';

    private function one(string $sql, array $params): ?array
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    private function allowed(array $actor): bool
    {
        return $this->one("SELECT id FROM users WHERE id = ? AND auth_version = ? AND role = 'admin' AND is_active = 1 AND must_change_password = 0", [(int)$actor['id'], (int)$actor['auth_version']]) !== null;
    }

    public function listing(array $actor, int $page, ?int $target): ?array
    {
        $this->pdo->exec('BEGIN');
        try {
            if (!$this->allowed($actor)) {
                $this->pdo->exec('COMMIT');
                return null;
            }
            $total = (int)$this->pdo->query('SELECT count(*) FROM users')->fetchColumn();
            $pages = max(1, (int)ceil($total / 25));
            $page = max(1, min($pages, $page));
            $offset = ($page - 1) * 25;
            $rows = $this->pdo->query('SELECT '.self::FIELDS.' FROM users ORDER BY id LIMIT 25 OFFSET '.$offset)->fetchAll(PDO::FETCH_ASSOC);
            $selected = $target === null ? null : $this->one('SELECT '.self::FIELDS.' FROM users WHERE id = ?', [$target]);
            $this->pdo->exec('COMMIT');
            return compact('rows', 'selected', 'page', 'pages', 'total');
        } catch (Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
    }

    public static function positiveInt(mixed $value): ?int
    {
        if ((!is_string($value) && !is_int($value)) || !preg_match('/\A[1-9][0-9]{0,18}\z/', (string)$value)) return null;
        $n = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        return $n === false ? null : $n;
    }

    private function log(array $actor, string $action, int $target, array $details): void
    {
        $targetRow=$this->one('SELECT COALESCE(a.directory_login,u.login) AS login FROM users u LEFT JOIN ad_identities a ON a.user_id=u.id WHERE u.id=?',[$target]);
        if($targetRow)$details['target_name']=$targetRow['login'];
        $stmt = $this->pdo->prepare("INSERT INTO audit_log (actor_id, action, target_type, target_id, safe_details, created_at, request_id) VALUES (?, ?, 'user', ?, ?, ?, ?)");
        $stmt->execute([(int)$actor['id'], $action, $target, json_encode($details, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), time(), RequestId::current()]);
    }

    public function mutate(array $actor, array $post): array
    {
        // Authorization is checked again inside the writer transaction. The preliminary
        // check avoids expensive password hashing for an unauthorized caller.
        if (!$this->allowed($actor)) return ['status' => 'forbidden'];
        $action = $post['operation'] ?? null;
        if (!in_array($action, ['create', 'profile', 'role', 'activate', 'deactivate', 'reset', 'revoke'], true)) return ['status' => 'invalid'];
        $role = $post['role'] ?? null;
        if (in_array($action, ['create', 'role'], true) && !in_array($role, ['user', 'operator', 'admin'], true)) return ['status' => 'invalid'];
        $hash = null;
        if (in_array($action, ['create', 'reset'], true)) {
            $password = $post['temporary_password'] ?? null;
            $confirm = $post['confirm_password'] ?? null;
            if (!is_string($password) || !is_string($confirm) || !$this->passwords->acceptable($password) || !hash_equals($password, $confirm)) return ['status' => 'password'];
            // Expensive work before acquiring SQLite writer lock.
            $hash = $this->passwords->hash($password);
        }
        $id = $version = null;
        $login = $name = $contacts = null;
        if ($action === 'create') {
            $login = $post['login'] ?? null;
            $name = ProfileService::fullName($post['full_name'] ?? null);
            if (!is_string($login) || $name === null) return ['status' => 'invalid'];
            $login = strtolower(trim($login));
            if (!UserRepository::validLogin($login)) return ['status' => 'invalid'];
            $contacts = ProfileService::contactFields(array_replace(array_fill_keys(array_keys(ProfileService::CONTACT_LIMITS), ''), array_intersect_key($post, ProfileService::CONTACT_LIMITS)));
            if ($contacts === null) return ['status' => 'invalid'];
        } else {
            $id = self::positiveInt($post['target_id'] ?? null);
            $version = self::positiveInt($post['target_version'] ?? null);
            if ($id === null || $version === null) return ['status' => 'invalid'];
            if ($action === 'profile') {
                $name = ProfileService::fullName($post['full_name'] ?? null);
                $contacts = ProfileService::contactFields($post);
                if ($name === null || $contacts === null) return ['status' => 'invalid'];
            }
        }
        $started = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE');
            $started = true;
            $result = ['status' => 'ok'];
            if (!$this->allowed($actor)) {
                $result = ['status' => 'forbidden'];
            } elseif ($action === 'create') {
                if ($this->one('SELECT id FROM users WHERE login = ?', [$login]) !== null) {
                    $result = ['status' => 'duplicate'];
                } else {
                    $stmt = $this->pdo->prepare('INSERT INTO users (login, full_name, password_hash, role, department, office, phone, email, must_change_password, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)');
                    $stmt->execute([$login, $name, $hash, $role, $contacts['department'], $contacts['office'], $contacts['phone'], $contacts['email'], time(), time()]);
                    $id = (int)$this->pdo->lastInsertId();
                    $this->log($actor, 'user.created', $id, ['role' => $role, 'temporary_password' => true]);
                }
            } else {
                $target = $this->one('SELECT id, login, role, is_active, auth_version, password_hash, full_name, department, office, phone, email FROM users WHERE id = ?', [$id]);
                if ($target === null) $result = ['status' => 'missing'];
                elseif ($action==='reset' && $target['password_hash']===AdIdentityService::NO_LOCAL_PASSWORD) $result=['status'=>'forbidden'];
                elseif ((int)$target['auth_version'] !== $version) $result = ['status' => 'conflict'];
                elseif ($action === 'profile' && (!is_string($post['profile_stamp'] ?? null) || !hash_equals(UserRepository::profileStamp($target, false), $post['profile_stamp']))) $result = ['status'=>'conflict'];
                elseif ($action === 'profile') {
                    $fields = ['full_name' => $name] + $contacts;
                    $changed = [];
                    foreach ($fields as $field => $value) {
                        if ($target[$field] !== $value) $changed[] = $field;
                    }
                    if ($changed === []) {
                        $result = ['status' => 'unchanged'];
                    } else {
                        $stmt = $this->pdo->prepare('UPDATE users SET full_name = ?, department = ?, office = ?, phone = ?, email = ?, updated_at = ? WHERE id = ? AND auth_version = ?');
                        $stmt->execute([$name, $contacts['department'], $contacts['office'], $contacts['phone'], $contacts['email'], time(), $id, $version]);
                        if ($stmt->rowCount() !== 1) throw new \RuntimeException('Unexpected profile update result');
                        $this->log($actor, 'user.profile', $id, ['changed_fields' => $changed]);
                    }
                }
                elseif ($action === 'role' && $target['role'] === $role || $action === 'activate' && (int)$target['is_active'] === 1 || $action === 'deactivate' && (int)$target['is_active'] === 0) $result = ['status' => 'unchanged'];
                elseif ($target['role'] === 'admin' && $target['password_hash']!==AdIdentityService::NO_LOCAL_PASSWORD && (int)$target['is_active'] === 1 && ($action === 'deactivate' || $action === 'role' && $role !== 'admin') && (int)$this->pdo->query("SELECT count(*) FROM users WHERE role = 'admin' AND is_active = 1 AND password_hash <> '!ad-managed'")->fetchColumn() <= 1) $result = ['status' => 'last_admin'];
                elseif ($action === 'reset' && password_verify($password, $target['password_hash'])) $result = ['status' => 'password'];
                else {
                    $details = [];
                    $set = '';
                    $args = [];
                    switch ($action) {
                        case 'role': $set = 'role = ?, '; $args[] = $role; $details = ['old_role' => $target['role'], 'new_role' => $role]; break;
                        case 'activate': case 'deactivate': $set = 'is_active = ?, '; $args[] = $action === 'activate' ? 1 : 0; $details = ['active' => $args[0]]; break;
                        case 'reset': $set = 'password_hash = ?, must_change_password = 1, '; $args[] = $hash; $details = ['temporary_password' => true]; break;
                    }
                    if ($target['role'] === 'operator' && ($action === 'deactivate' || $action === 'role' && $role !== 'operator')) {
                        $memberships = $this->pdo->prepare('SELECT queue_id FROM queue_operators WHERE user_id = ? ORDER BY queue_id');
                        $memberships->execute([$id]);
                        $removed = array_map('intval', $memberships->fetchAll(PDO::FETCH_COLUMN));
                        if ($removed !== []) $details['queue_ids_removed'] = $removed;
                    }
                    if (in_array($target['role'], ['operator','admin'], true) && ($action === 'deactivate' || $action === 'role' && $role !== $target['role'])) {
                        $details['tickets_released'] = (new TicketService($this->pdo))->releaseAssignmentsLocked($actor, $id);
                    }
                    $stmt = $this->pdo->prepare('UPDATE users SET '.$set.'auth_version = auth_version + 1, updated_at = ? WHERE id = ? AND auth_version = ?');
                    $stmt->execute([...$args, time(), $id, $version]);
                    if ($stmt->rowCount() !== 1) throw new \RuntimeException('Unexpected user update result');
                    if ($action === 'reset') {
                        $stmt = $this->pdo->prepare('DELETE FROM login_account_limits WHERE login_key = ?');
                        $stmt->execute([hash('sha256', strtolower($target['login']))]);
                        $stmt = $this->pdo->prepare('DELETE FROM reauth_limits WHERE user_id = ?');
                        $stmt->execute([$id]);
                    }
                    $this->log($actor, 'user.'.$action, $id, $details);
                }
            }
            $this->pdo->exec('COMMIT');
            $started = false;
            return $result + ['id' => $id];
        } catch (Throwable $e) {
            if ($started) $this->pdo->exec('ROLLBACK');
            if ($e instanceof PDOException && in_array(((int)($e->errorInfo[1] ?? 0)) & 255, [5, 6], true)) return ['status' => 'busy'];
            throw $e;
        }
    }
}
