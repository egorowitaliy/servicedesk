<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use PDO;
use PDOException;
use Throwable;
use ServiceDesk\Core\RequestId;

final readonly class QueueService
{
    public function __construct(private PDO $pdo) {}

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

    private function members(int $id): array
    {
        $stmt = $this->pdo->prepare('SELECT user_id FROM queue_operators WHERE queue_id = ? ORDER BY user_id');
        $stmt->execute([$id]);
        return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    }

    public function listing(array $actor, ?int $id): array
    {
        $started = false;
        try {
            $this->pdo->exec('BEGIN'); $started = true;
            if (!$this->allowed($actor)) $result = ['status' => 'forbidden'];
            else {
                $selected = $id === null ? null : $this->one('SELECT * FROM queues WHERE id = ?', [$id]);
                if ($id !== null && $selected === null) $result = ['status' => 'missing'];
                else {
                    $rows = $this->pdo->query('SELECT q.*, (SELECT count(*) FROM queue_operators m WHERE m.queue_id = q.id) AS operator_count FROM queues q ORDER BY q.sort_order, q.id')->fetchAll(PDO::FETCH_ASSOC);
                    $operators = $this->pdo->query("SELECT id, login, full_name FROM users WHERE role = 'operator' AND is_active = 1 ORDER BY full_name, id")->fetchAll(PDO::FETCH_ASSOC);
                    $members = $id === null ? [] : $this->members($id);
                    $events = [];
                    if ($id !== null) {
                        $stmt = $this->pdo->prepare("SELECT a.action, a.created_at, a.safe_details, a.request_id, u.login AS actor FROM audit_log a JOIN users u ON u.id = a.actor_id WHERE a.target_type = 'queue' AND a.target_id = ? ORDER BY a.id DESC LIMIT 25");
                        $stmt->execute([$id]); $events = $stmt->fetchAll(PDO::FETCH_ASSOC);
                    }
                    $result = ['status' => 'ok'] + compact('rows', 'selected', 'operators', 'members', 'events');
                }
            }
            $this->pdo->exec('COMMIT'); $started = false;
            return $result;
        } catch (Throwable $e) {
            if ($started) $this->pdo->exec('ROLLBACK');
            if ($e instanceof PDOException && in_array(((int)($e->errorInfo[1] ?? 0)) & 255, [5, 6], true)) return ['status' => 'busy'];
            throw $e;
        }
    }

    private static function text(mixed $value, int $limit, bool $multiline): ?string
    {
        if (!is_string($value) || strlen($value) > $limit * 4 || preg_match('//u', $value) !== 1) return null;
        $value = trim(str_replace("\r\n", "\n", $value));
        if (preg_match($multiline ? '/[\x00-\x08\x0B-\x1F\x7F-\x9F]/u' : '/\p{Cc}/u', $value) !== 0 || mb_strlen($value, 'UTF-8') > $limit) return null;
        return $value;
    }

    public function mutate(array $actor, array $post): array
    {
        if (!$this->allowed($actor)) return ['status' => 'forbidden'];
        $op = $post['operation'] ?? null;
        if (!in_array($op, ['create', 'edit'], true)) return ['status' => 'invalid'];
        $name = self::text($post['name'] ?? null, 120, false);
        $description = self::text($post['description'] ?? '', 2000, true);
        $sort = $post['sort_order'] ?? null;
        $active = $post['is_active'] ?? null;
        $raw = $post['operators'] ?? [];
        if ($name === null || $name === '' || $description === null || (!is_string($sort) && !is_int($sort)) || !preg_match('/\A(?:0|[1-9][0-9]{0,5})\z/', (string)$sort) || !in_array($active, ['0','1',0,1], true) || !is_array($raw) || !array_is_list($raw) || count($raw) > 500) return ['status' => 'invalid'];
        $members = [];
        foreach ($raw as $value) {
            $member = AdminUserService::positiveInt($value);
            if ($member === null || in_array($member, $members, true)) return ['status' => 'invalid'];
            $members[] = $member;
        }
        sort($members, SORT_NUMERIC);
        $id = $op === 'edit' ? AdminUserService::positiveInt($post['id'] ?? null) : null;
        $revision = $op === 'edit' ? AdminUserService::positiveInt($post['revision'] ?? null) : null;
        if ($op === 'edit' && ($id === null || $revision === null)) return ['status' => 'invalid'];
        $started = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE'); $started = true;
            $result = $this->mutateLocked($actor, $op, $id, $revision, $name, $description, (int)$sort, (int)$active, $members);
            $this->pdo->exec('COMMIT'); $started = false;
            return $result;
        } catch (Throwable $e) {
            if ($started) $this->pdo->exec('ROLLBACK');
            if ($e instanceof PDOException && in_array(((int)($e->errorInfo[1] ?? 0)) & 255, [5, 6], true)) return ['status' => 'busy'];
            throw $e;
        }
    }

    private function mutateLocked(array $actor, string $op, ?int $id, ?int $revision, string $name, string $description, int $sort, int $active, array $members): array
    {
        if (!$this->allowed($actor)) return ['status' => 'forbidden'];
        $old = $id === null ? null : $this->one('SELECT * FROM queues WHERE id = ?', [$id]);
        if ($op === 'edit' && $old === null) return ['status' => 'missing'];
        if ($old !== null && (int)$old['revision'] !== $revision) return ['status' => 'conflict'];
        foreach ($members as $member) {
            if ($this->one("SELECT id FROM users WHERE id = ? AND role = 'operator' AND is_active = 1", [$member]) === null) return ['status' => 'operator_invalid'];
        }
        if ($old !== null && $active === 0 && $this->one("SELECT id FROM tickets WHERE queue_id=? AND status<>'closed' LIMIT 1", [$id]) !== null) return ['status' => 'open_tickets'];
        $previous = $id === null ? [] : $this->members($id);
        if ($old !== null && $old['name'] === $name && $old['description'] === $description && (int)$old['sort_order'] === $sort && (int)$old['is_active'] === $active && $previous === $members) return ['status' => 'unchanged', 'id' => $id];
        $now = time();
        if ($op === 'create') {
            $stmt = $this->pdo->prepare('INSERT INTO queues (name, description, sort_order, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)');
            $stmt->execute([$name, $description, $sort, $active, $now, $now]);
            $id = (int)$this->pdo->lastInsertId();
        } else {
            $stmt = $this->pdo->prepare('UPDATE queues SET name = ?, description = ?, sort_order = ?, is_active = ?, updated_at = ?, revision = revision + 1 WHERE id = ? AND revision = ?');
            $stmt->execute([$name, $description, $sort, $active, $now, $id, $revision]);
            if ($stmt->rowCount() !== 1) throw new \RuntimeException('Unexpected queue update result');
        }
        $delete = $this->pdo->prepare('DELETE FROM queue_operators WHERE queue_id = ? AND user_id = ?');
        $insert = $this->pdo->prepare('INSERT INTO queue_operators (queue_id, user_id) VALUES (?, ?)');
        $released = [];
        foreach (array_diff($previous, $members) as $member) {
            array_push($released, ...(new TicketService($this->pdo))->releaseAssignmentsLocked($actor, $member, $id));
            $delete->execute([$id, $member]);
        }
        foreach (array_diff($members, $previous) as $member) $insert->execute([$id, $member]);
        $details = ['target_name'=>$name, 'active' => $active, 'sort_order' => $sort, 'name_changed' => $old === null || $old['name'] !== $name, 'description_changed' => $old === null || $old['description'] !== $description, 'operators_added' => array_values(array_diff($members, $previous)), 'operators_removed' => array_values(array_diff($previous, $members)), 'tickets_released' => $released];
        $stmt = $this->pdo->prepare("INSERT INTO audit_log (actor_id, action, target_type, target_id, safe_details, created_at, request_id) VALUES (?, ?, 'queue', ?, ?, ?, ?)");
        $stmt->execute([(int)$actor['id'], $op === 'create' ? 'queue.created' : 'queue.updated', $id, json_encode($details, JSON_THROW_ON_ERROR), $now, RequestId::current()]);
        return ['status' => 'ok', 'id' => $id];
    }
}
