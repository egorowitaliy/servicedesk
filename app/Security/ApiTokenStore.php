<?php
declare(strict_types=1);
namespace ServiceDesk\Security;

use PDO;
use ServiceDesk\Core\Request;

/** Disposable runtime database; intentionally outside portable backups. */
final readonly class ApiTokenStore
{
    private PDO $db;
    public const RELATIVE_PATH='/storage/cache/api-auth-v1.sqlite';
    public function __construct(string $path,bool $readOnly=false)
    {
        $dir=dirname($path);
        if (!is_dir($dir) || is_link($dir) || is_link($path) || (file_exists($path)&&!is_file($path)) || ($readOnly&&!is_file($path))) {
            throw new \RuntimeException('Unsafe API runtime path');
        }
        $old=umask(0077);
        try { $this->db=new PDO('sqlite:'.$path,null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]); }
        finally { umask($old); }
        if (!is_file($path) || is_link($path) || (fileperms($path)&0777)!==0600) throw new \RuntimeException('Unsafe API runtime permissions');
        $this->db->exec('PRAGMA busy_timeout=2000');
        $this->db->exec('PRAGMA trusted_schema=OFF');
        if($readOnly){$this->db->exec('PRAGMA query_only=ON');return;}
        $this->db->exec('PRAGMA synchronous=FULL');
        if ($this->db->query('PRAGMA journal_mode')->fetchColumn()!=='delete') throw new \RuntimeException('Unexpected API journal mode');
        $this->db->exec("CREATE TABLE IF NOT EXISTS credentials (
            digest TEXT PRIMARY KEY NOT NULL CHECK(length(digest)=64),
            kind TEXT NOT NULL CHECK(kind IN ('access','challenge')),
            user_id INTEGER NOT NULL CHECK(user_id>0), auth_version INTEGER NOT NULL CHECK(auth_version>0),
            host TEXT NOT NULL, ip TEXT NOT NULL, generation TEXT NOT NULL CHECK(length(generation)=32),
            fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),
            method TEXT NOT NULL CHECK(method IN ('password','trusted_network','two_factor','pending')),
            issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>issued_at)
        ) STRICT");
        $this->db->exec('CREATE INDEX IF NOT EXISTS credential_expiry ON credentials(expires_at)');
        $this->db->exec('CREATE INDEX IF NOT EXISTS credential_user ON credentials(user_id)');
    }
    private static function valid(mixed $token): bool { return is_string($token)&&preg_match('/\A[a-f0-9]{64}\z/',$token)===1; }
    private function tx(callable $fn): mixed
    {
        $this->db->exec('BEGIN IMMEDIATE');
        try {$v=$fn();$this->db->exec('COMMIT');return $v;}
        catch(\Throwable $e){$this->db->exec('ROLLBACK');throw $e;}
    }
    public function issue(string $kind,array $identity,Request $r,string $generation,string $fingerprint,string $method,int $ttl,?int $now=null): ?string
    {
        $now??=time();
        if ($ttl<1 || $ttl>3600 || !in_array($kind,['access','challenge'],true)) throw new \RuntimeException('Invalid credential lifetime');
        return $this->tx(function()use($kind,$identity,$r,$generation,$fingerprint,$method,$ttl,$now){
            $q=$this->db->prepare('DELETE FROM credentials WHERE expires_at<=? OR issued_at>?');
            $q->execute([$now,$now]);
            $q=$this->db->prepare('SELECT count(*) FROM credentials WHERE user_id=? AND auth_version=? AND generation=? AND fingerprint=?');$q->execute([(int)$identity['user_id'],(int)$identity['auth_version'],$generation,$fingerprint]);
            if ((int)$q->fetchColumn()>=20 || (int)$this->db->query('SELECT count(*) FROM credentials')->fetchColumn()>=10000) return null;
            $token=bin2hex(random_bytes(32));
            $q=$this->db->prepare('INSERT INTO credentials VALUES(?,?,?,?,?,?,?,?,?,?,?)');
            $q->execute([hash('sha256',$token),$kind,(int)$identity['user_id'],(int)$identity['auth_version'],$r->host,LoginThrottle::normalizeIp($r->ip),$generation,$fingerprint,$method,$now,$now+$ttl]);
            return $token;
        });
    }
    public function find(mixed $token,string $kind,Request $r,string $generation,string $fingerprint,bool $consume=false,?int $now=null): ?array
    {
        if (!self::valid($token)) return null;
        $now??=time();
        $fn=function()use($token,$kind,$r,$generation,$fingerprint,$consume,$now){
            $digest=hash('sha256',$token);
            $q=$this->db->prepare('SELECT * FROM credentials WHERE digest=? AND kind=? AND host=? AND ip=? AND generation=? AND fingerprint=? AND issued_at<=? AND expires_at>?');
            $q->execute([$digest,$kind,$r->host,LoginThrottle::normalizeIp($r->ip),$generation,$fingerprint,$now,$now]);
            $row=$q->fetch();$q->closeCursor();
            if ($row===false) return null;
            if ($consume) {$q=$this->db->prepare('DELETE FROM credentials WHERE digest=?');$q->execute([$digest]);if($q->rowCount()!==1)return null;}
            return $row;
        };
        return $consume?$this->tx($fn):$fn();
    }
    public function revoke(mixed $token): void
    {
        if(!self::valid($token))return;
        $q=$this->db->prepare('DELETE FROM credentials WHERE digest=?');$q->execute([hash('sha256',$token)]);
    }
    public function cleanup(bool $dryRun=false,?int $now=null): int
    {
        $now??=time();$q=$this->db->prepare(($dryRun?'SELECT count(*) FROM':'DELETE FROM').' credentials WHERE expires_at<=? OR issued_at>?');$q->execute([$now,$now]);
        return $dryRun?(int)$q->fetchColumn():$q->rowCount();
    }
}
