<?php
declare(strict_types=1);
namespace ServiceDesk\Services;

use PDO;
use ServiceDesk\Core\RequestId;

/** Persistent admin switch; changing it invalidates all existing API credentials. */
final readonly class ApiSettings
{
    public const KEY='api.control';
    public const MIN_TTL=60;
    public const MAX_TTL=3600;
    public function __construct(private PDO $pdo) {}

    public static function decode(string $raw): array
    {
        try { $s=json_decode($raw,true,16,JSON_THROW_ON_ERROR); }
        catch (\JsonException) { throw new \RuntimeException('Invalid API control setting'); }
        if (!is_array($s) || count($s)!==3 || !is_bool($s['enabled']??null)
            || !is_int($s['ttl']??null) || $s['ttl']<self::MIN_TTL || $s['ttl']>self::MAX_TTL
            || !is_string($s['generation']??null) || !preg_match('/\A[a-f0-9]{32}\z/',$s['generation'])) {
            throw new \RuntimeException('Invalid API control setting');
        }
        return $s;
    }
    public static function readFrom(PDO $pdo): array
    {
        $q=$pdo->prepare('SELECT value_json FROM settings WHERE key=?');$q->execute([self::KEY]);$raw=$q->fetchColumn();
        return $raw===false?['enabled'=>false,'ttl'=>1800,'generation'=>str_repeat('0',32)]:self::decode((string)$raw);
    }
    public function read(): array { return self::readFrom($this->pdo); }
    public function update(array $actor, array $post, bool $ceiling): string
    {
        $enabled=$post['enabled']??null;$ttl=AdminUserService::positiveInt($post['ttl']??null);
        $expected=$post['generation']??null;$rotate=$post['revoke_all']??'0';
        if (!in_array($enabled,['0','1'],true) || $ttl===null || $ttl<self::MIN_TTL || $ttl>self::MAX_TTL
            || !is_string($expected) || !preg_match('/\A[a-f0-9]{32}\z/',$expected)
            || !in_array($rotate,['0','1'],true) || ($enabled==='1'&&!$ceiling)) return 'invalid';
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $q=$this->pdo->prepare("SELECT 1 FROM users WHERE id=? AND auth_version=? AND is_active=1 AND role='admin' AND must_change_password=0");
            $q->execute([(int)$actor['id'],(int)$actor['auth_version']]);
            if (!$q->fetchColumn()) {$this->pdo->exec('COMMIT');return 'forbidden';}
            $old=$this->read();
            if (!hash_equals($old['generation'],$expected)) {$this->pdo->exec('COMMIT');return 'conflict';}
            $on=$enabled==='1';
            if ($old['enabled']===$on && $old['ttl']===$ttl && $rotate==='0') {$this->pdo->exec('COMMIT');return 'ok';}
            $new=['enabled'=>$on,'ttl'=>$ttl,'generation'=>bin2hex(random_bytes(16))];$now=time();
            $q=$this->pdo->prepare('INSERT INTO settings(key,value_json,updated_at,updated_by) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json,updated_at=excluded.updated_at,updated_by=excluded.updated_by');
            $q->execute([self::KEY,json_encode($new,JSON_THROW_ON_ERROR),$now,(int)$actor['id']]);
            $q=$this->pdo->prepare("INSERT INTO audit_log(actor_id,action,target_type,target_id,safe_details,created_at,request_id) VALUES(?,'api.settings','settings',1,?,?,?)");
            $q->execute([(int)$actor['id'],json_encode(['target_name'=>'REST API','old_enabled'=>$old['enabled'],'new_enabled'=>$on,'old_ttl'=>$old['ttl'],'new_ttl'=>$ttl,'revoked_all'=>true],JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE),$now,RequestId::current()]);
            $this->pdo->exec('COMMIT');return 'ok';
        } catch (\Throwable $e) {$this->pdo->exec('ROLLBACK');throw $e;}
    }
}
