<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
use PDO;
use PDOException;
use Throwable;
use ServiceDesk\Core\RequestId;

final readonly class CleanupService
{
    public const BATCH=50;
    public function __construct(private PDO $pdo,private string $storage) {}
    private function rows(string $sql,array $args=[]):array {
        $s=$this->pdo->prepare($sql);$s->execute($args);return $s->fetchAll(PDO::FETCH_ASSOC);
    }
    private function run(string $sql,array $args=[]):int {
        $s=$this->pdo->prepare($sql);$s->execute($args);return $s->rowCount();
    }
    private function allowed(array $actor):bool {
        return (bool)$this->rows("SELECT id FROM users WHERE id=? AND auth_version=? AND is_active=1 AND role='admin' AND must_change_password=0",[(int)($actor['id']??0),(int)($actor['auth_version']??0)]);
    }
    private function selection(array $query):?array {
        $p=AdminReportService::period($query);
        $q=$query['queue']??'';
        if(!$p||$p['start']===null||$p['end']===null||($q!==''&&AdminUserService::positiveInt($q)===null))return null;
        if($q!==''&&!$this->rows('SELECT id FROM queues WHERE id=?',[(int)$q]))return null;
        return ['from'=>$p['from'],'to'=>$p['to'],'start'=>$p['start'],'end'=>$p['end'],'queue'=>$q===''?'':(string)(int)$q];
    }
    private function plan(array $p):array {
        $where="status='closed' AND closed_at>=? AND closed_at<?";$args=[$p['start'],$p['end']];
        if($p['queue']!==''){$where.=' AND queue_id=?';$args[]=(int)$p['queue'];}
        $total=(int)$this->rows('SELECT count(*) AS n FROM tickets WHERE '.$where,$args)[0]['n'];
        $tickets=$this->rows('SELECT id,revision,closed_at FROM tickets WHERE '.$where.' ORDER BY id LIMIT '.self::BATCH,$args);
        $ids=array_map('intval',array_column($tickets,'id'));$messages=0;$files=[];
        if($ids){$in=implode(',',array_fill(0,count($ids),'?'));
            $messages=(int)$this->rows("SELECT count(*) AS n FROM ticket_messages WHERE ticket_id IN ($in)",$ids)[0]['n'];
            $files=$this->rows("SELECT a.storage_key,a.size_bytes,a.sha256 FROM ticket_attachments a JOIN ticket_messages m ON m.id=a.message_id WHERE m.ticket_id IN ($in) ORDER BY a.storage_key",$ids);
        }
        $fingerprint=hash('sha256',json_encode([$p,$total,$tickets,$messages,$files],JSON_THROW_ON_ERROR));
        return ['status'=>'ok','period'=>$p,'total'=>$total,'tickets'=>count($ids),'messages'=>$messages,'files'=>count($files),'bytes'=>array_sum(array_column($files,'size_bytes')),'fingerprint'=>$fingerprint,'ids'=>$ids,'blobs'=>$files];
    }
    public function preview(array $actor,array $query):array {
        $this->pdo->exec('BEGIN');
        try {
            $p=$this->allowed($actor)?$this->selection($query):null;
            $r=$p?$this->plan($p):['status'=>$this->allowed($actor)?'invalid':'forbidden'];
            unset($r['ids'],$r['blobs']);$this->pdo->exec('COMMIT');return $r;
        }catch(Throwable $e){$this->pdo->exec('ROLLBACK');throw $e;}
    }
    public function purge(array $actor,array $post):array {
        $fingerprint=$post['fingerprint']??null;
        if(!is_string($fingerprint)||!preg_match('/\A[0-9a-f]{64}\z/',$fingerprint))return ['status'=>'invalid'];
        if(!is_dir($this->storage)||is_link($this->storage))return ['status'=>'busy'];
        $lock=fopen($this->storage,'r');if($lock===false)return ['status'=>'busy'];
        if(!flock($lock,LOCK_EX|LOCK_NB)){fclose($lock);return ['status'=>'busy'];}
        $started=false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE');$started=true;
            $p=$this->allowed($actor)?$this->selection($post):null;
            if(!$p){$this->pdo->exec('ROLLBACK');$started=false;return ['status'=>$this->allowed($actor)?'invalid':'forbidden'];}
            $r=$this->plan($p);
            if(!hash_equals($r['fingerprint'],$fingerprint)||!$r['ids']){$this->pdo->exec('ROLLBACK');$started=false;return ['status'=>'conflict'];}
            foreach($r['blobs'] as $f)$this->run('INSERT INTO file_deletion_jobs(storage_key,created_at) VALUES(?,?)',[$f['storage_key'],time()]);
            $ids=$r['ids'];$in=implode(',',array_fill(0,count($ids),'?'));
            $this->run("DELETE FROM ticket_attachments WHERE message_id IN (SELECT id FROM ticket_messages WHERE ticket_id IN ($in))",$ids);
            $this->run("DELETE FROM ticket_messages WHERE ticket_id IN ($in)",$ids);
            $this->run("DELETE FROM ticket_events WHERE ticket_id IN ($in)",$ids);
            if($this->run("DELETE FROM tickets WHERE status='closed' AND id IN ($in)",$ids)!==count($ids))throw new \RuntimeException('Cleanup selection changed');
            $details=['from'=>$p['from'],'to'=>$p['to'],'queue_id'=>$p['queue'],'queue_name'=>$p['queue']===''?'Все':$this->rows('SELECT name FROM queues WHERE id=?',[(int)$p['queue']])[0]['name'],'tickets'=>$r['tickets'],'messages'=>$r['messages'],'files'=>$r['files'],'bytes'=>$r['bytes']];
            $this->run("INSERT INTO audit_log(actor_id,action,target_type,target_id,safe_details,created_at,request_id) VALUES(?,'maintenance.cleanup','maintenance',1,?,?,?)",[(int)$actor['id'],json_encode($details,JSON_THROW_ON_ERROR),time(),RequestId::current()]);
            $this->pdo->exec('COMMIT');$started=false;
            // Durable jobs committed with the database deletion. Immediate best-effort
            // unlink under the same exclusive lock; backup worker retries leftovers.
            $pending=$this->deleteLocked(array_column($r['blobs'],'storage_key'));
            return ['status'=>'ok','tickets'=>$r['tickets'],'files'=>$r['files'],'pending'=>$pending];
        }catch(Throwable $e){if($started)$this->pdo->exec('ROLLBACK');if($e instanceof PDOException&&in_array(((int)($e->errorInfo[1]??0))&255,[5,6],true))return ['status'=>'busy'];throw $e;}
        finally{fclose($lock);}
    }
    private function deletionFailed(string $key): void {
        try{$this->run("UPDATE file_deletion_jobs SET attempts=attempts+1,last_error='File cleanup failed' WHERE storage_key=?",[$key]);}catch(Throwable){}
    }
    private function deleteLocked(array $keys):int {
        $pending=0;$removed=[];
        foreach($keys as $key){
            try {
                $path=$this->storage.'/'.$key;
                if(!preg_match('/\A[0-9a-f]{64}\z/',$key)||$this->rows('SELECT id FROM ticket_attachments WHERE storage_key=?',[$key]))throw new \RuntimeException('Unsafe blob');
                clearstatcache(true,$path);
                if(is_link($path))throw new \RuntimeException('Unsafe blob');
                if(file_exists($path)){
                    $st=lstat($path);
                    if(!$st||($st['mode']&0170000)!==0100000||$st['nlink']!==1||!@unlink($path))throw new \RuntimeException('Cannot unlink blob');
                }
                $removed[]=$key;
            }catch(Throwable){$pending++;$this->deletionFailed($key);}
        }
        if(!$removed)return $pending;
        // An absent file may be from an earlier interrupted unlink. Sync the
        // directory even for absent paths before removing durable retry jobs.
        try {
            $dir=fopen($this->storage,'r');if($dir===false)throw new \RuntimeException('Cannot open deletion directory');
            try{if(!fsync($dir))throw new \RuntimeException('Cannot sync deletion directory');}finally{fclose($dir);}
        }catch(Throwable){
            foreach($removed as $key)$this->deletionFailed($key);
            return $pending+count($removed);
        }
        foreach($removed as $key){
            try{$this->run('DELETE FROM file_deletion_jobs WHERE storage_key=?',[$key]);}
            catch(Throwable){$pending++;$this->deletionFailed($key);}
        }
        return $pending;
    }
    public function retry():int {
        if(!is_dir($this->storage)||is_link($this->storage))throw new \RuntimeException('Storage unavailable');
        $lock=fopen($this->storage,'r');if($lock===false)throw new \RuntimeException('Storage unavailable');
        try{
            if(!flock($lock,LOCK_EX|LOCK_NB))throw new \RuntimeException('Storage busy');
            $keys=array_column($this->rows('SELECT storage_key FROM file_deletion_jobs ORDER BY created_at,storage_key LIMIT 500'),'storage_key');
            $this->deleteLocked($keys);
            return (int)$this->rows('SELECT count(*) AS n FROM file_deletion_jobs')[0]['n'];
        }finally{fclose($lock);}
    }

}
