<?php
declare(strict_types=1);
namespace ServiceDesk\Services;

use PDO;
use RuntimeException;
use InvalidArgumentException;

// All file writers take a shared directory flock before starting a DB write.
// Backup and future physical deletion take an exclusive flock on the same inode.
// Files are immutable once published; never follow user-supplied paths.
final readonly class AttachmentStore
{
    private const TYPES=['png'=>'image/png','jpg'=>'image/jpeg','jpeg'=>'image/jpeg','pdf'=>'application/pdf'];
    public function __construct(private string $root, private array $config) {}
    public function enabled(): bool { return ($this->config['enabled']??false)===true; }
    private function limit(string $key,int $max): int {
        $n=$this->config[$key]??null;
        if(!is_int($n)||$n<1||$n>$max) throw new RuntimeException('Invalid attachment configuration');
        return $n;
    }
    public function options(): array {
        if(!$this->enabled()) return ['enabled'=>false];
        $ext=$this->config['allowed_extensions']??null;
        if(!is_array($ext)||!$ext||array_diff($ext,array_keys(self::TYPES))) throw new RuntimeException('Unsupported attachment format configuration');
        return ['enabled'=>true,'extensions'=>array_values($ext),'max_files'=>$this->limit('max_files',20),'max_file_bytes'=>$this->limit('max_file_bytes',33554432),'max_message_bytes'=>$this->limit('max_message_bytes',60*1024*1024)];
    }
    // PHP may discard multipart fields before application code sees them. Reserve one
    // extra upload slot to make saturation a definite rejection, not a partial send.
    public static function constrainOptions(array $options, bool $enabled, int $count, int $fileBytes, int $postBytes): array {
        if (!$options['enabled'] || !$enabled || $count < 2 || $fileBytes < 1 || $postBytes < 0) return ['enabled'=>false];
        $options['max_files']=min($options['max_files'],$count-1);
        if ($postBytes > 0) {
            // Space for UTF-8 text fields, filenames and multipart framing.
            $options['max_message_bytes']=min($options['max_message_bytes'],max(0,$postBytes-65536));
        }
        $options['max_file_bytes']=min($options['max_file_bytes'],$fileBytes,$options['max_message_bytes']);
        return $options['max_file_bytes']>0 ? $options : ['enabled'=>false];
    }
    public function uploadOptions(): array {
        return self::constrainOptions($this->options(), (bool)ini_get('file_uploads'),
            (int)ini_get('max_file_uploads'), ini_parse_quantity((string)ini_get('upload_max_filesize')),
            ini_parse_quantity((string)ini_get('post_max_size')));
    }
    public function inspect(string $path,string $name): array {
        $o=$this->options();
        if(!$o['enabled']||!is_file($path)||is_link($path)||preg_match('//u',$name)!==1||strlen($name)>255||$name===''||preg_match('~[\p{Cc}\p{Cf}/\\\\:]~u',$name)!==0||$name==='.'||$name==='..') throw new InvalidArgumentException('Invalid attachment');
        $ext=strtolower(pathinfo($name,PATHINFO_EXTENSION));
        $size=filesize($path);
        if(!in_array($ext,$o['extensions'],true)||$size===false||$size<1||$size>$o['max_file_bytes']) throw new InvalidArgumentException('Invalid attachment size or extension');
        $mime=(new \finfo(FILEINFO_MIME_TYPE))->file($path);
        if($mime!==self::TYPES[$ext]) throw new InvalidArgumentException('Invalid attachment MIME');
        if($mime==='application/pdf') {
            if(file_get_contents($path,false,null,0,5)!=='%PDF-') throw new InvalidArgumentException('Invalid PDF');
        } else {
            $image=@getimagesize($path);
            if($image===false||$image['mime']!==$mime||$image[0]<1||$image[1]<1) throw new InvalidArgumentException('Invalid image');
        }
        $hash=hash_file('sha256',$path);
        if($hash===false) throw new RuntimeException('Cannot hash attachment');
        return ['path'=>$path,'name'=>$name,'mime'=>$mime,'size'=>$size,'sha256'=>$hash];
    }
    public function uploads(array $input, mixed $expectedCount=null): array {
        // Client count only detects incomplete delivery; it never replaces server-side limits.
        if ($expectedCount!==null && (!is_string($expectedCount) || !preg_match('/\A(?:0|[1-9][0-9]{0,3})\z/',$expectedCount))) throw new InvalidArgumentException('Malformed upload count');
        if ($input===[]) {
            if ($expectedCount!==null && $expectedCount!=='0') throw new InvalidArgumentException('Incomplete upload');
            return [];
        }
        if(array_keys($input)!==['files']||!is_array($input['files'])) throw new InvalidArgumentException('Unexpected file field');
        $f=$input['files'];
        foreach(['name','tmp_name','error','size'] as $k) if(!isset($f[$k])||!is_array($f[$k])||!array_is_list($f[$k])||count($f[$k])!==count($f['name'])) throw new InvalidArgumentException('Malformed upload');
        $active=array_filter($f['error'],static fn($err)=>$err!==UPLOAD_ERR_NO_FILE);
        if ($expectedCount!==null && (int)$expectedCount!==count($active)) throw new InvalidArgumentException('Incomplete upload');
        if (!$active) return [];
        $o=$this->uploadOptions();
        if (!$o['enabled'] || count($active)>$o['max_files']) throw new InvalidArgumentException('Upload count limits incompatible or exceeded');
        $total=0;
        foreach ($active as $i=>$err) {
            $size=$f['size'][$i];
            if ($err!==UPLOAD_ERR_OK || !is_int($size) || $size<1 || $size>$o['max_file_bytes']) throw new InvalidArgumentException('Upload size or status invalid');
            $total+=$size;
        }
        if ($total>$o['max_message_bytes']) throw new InvalidArgumentException('Upload aggregate size exceeded');
        $result=[];
        foreach($f['error'] as $i=>$err) {
            if($err===UPLOAD_ERR_NO_FILE) continue;
            if($err!==UPLOAD_ERR_OK||!is_string($f['tmp_name'][$i])||!is_string($f['name'][$i])||!is_uploaded_file($f['tmp_name'][$i])) throw new InvalidArgumentException('Upload failed');
            $result[]=$this->inspect($f['tmp_name'][$i],$f['name'][$i]);
        }
        $this->validateBatch($result);
        return $result;
    }
    public function validateBatch(array $files): void {
        if(!$files) return;
        $o=$this->options();
        if(!$o['enabled']||count($files)>$o['max_files']||array_sum(array_column($files,'size'))>$o['max_message_bytes']) throw new InvalidArgumentException('Attachment limits exceeded');
    }
    public function lock(): mixed {
        if(!is_dir($this->root)||is_link($this->root)) throw new RuntimeException('Attachment storage unavailable');
        $lock=fopen($this->root,'r');
        if($lock===false) throw new RuntimeException('Cannot open attachment storage');
        if(!flock($lock,LOCK_SH|LOCK_NB)){fclose($lock);return null;}
        return $lock;
    }
    public static function signature(array $files): array {
        return array_map(static fn(array $f):array=>[$f['name'],$f['mime'],$f['size'],$f['sha256']],$files);
    }
    private const FREE_RESERVE = 64*1024*1024;
    public function hasCapacity(PDO $pdo,array $files,bool $staged): bool {
        if(!$files)return true;
        $used=(int)$pdo->query('SELECT COALESCE(SUM(size_bytes),0) FROM ticket_attachments')->fetchColumn();
        $bytes=array_sum(array_column($files,'size'));
        $free=disk_free_space($this->root);
        // Read-only preflight accounts for bytes to copy; the writer rechecks quota
        // after staging, when the free-space calculation already includes these bytes.
        return $used+$bytes<=$this->limit('quota_bytes',PHP_INT_MAX)&&$free!==false&&$free>=self::FREE_RESERVE+($staged?0:$bytes);
    }
    private function syncDirectory(): void {
        $dir=fopen($this->root,'r'); if($dir===false)throw new RuntimeException('Cannot sync attachment directory');
        try{if(!fsync($dir))throw new RuntimeException('Cannot sync attachment directory');}finally{fclose($dir);}
    }
    // Shared attachment barrier MUST span preparation, SQL commit and disposal.
    // Random blobs are not visible through HTTP until their metadata commits.
    // A crash before commit can leave an orphan, never a dangling committed row.
    public function prepare(array $files): array {
        $prepared=[];
        try {
            foreach($files as $f){
                $key=bin2hex(random_bytes(32)); $path=$this->root.'/'.$key;
                $out=fopen($path,'xb'); if($out===false)throw new RuntimeException('Cannot allocate attachment');
                $prepared[]=array_replace($f,['storage_key'=>$key]);
                try {
                    if(!chmod($path,0600))throw new RuntimeException('Cannot protect attachment');
                    $in=fopen($f['path'],'rb'); if($in===false)throw new RuntimeException('Cannot read upload');
                    try {$n=stream_copy_to_stream($in,$out,$f['size']+1);}finally{fclose($in);}
                    if($n!==$f['size']||!fflush($out)||!fsync($out))throw new RuntimeException('Incomplete attachment write');
                }finally{fclose($out);}
                if(hash_file('sha256',$path)!==$f['sha256'])throw new RuntimeException('Attachment hash mismatch');
            }
            $this->syncDirectory();
            return $prepared;
        } catch (\Throwable $e) {
            // No SQL transaction has started, so none of these private random keys is committed.
            foreach($prepared as $f) @unlink($this->root.'/'.$f['storage_key']);
            try{$this->syncDirectory();}catch(\Throwable){}
            throw $e;
        }
    }
    // On a normal SQL result, remove only blobs prepared by this request that
    // were not referenced (e.g. idempotent retry, quota, denied or busy).
    // On an uncertain DB outcome leave blobs for read-only orphan inventory.
    public function discardUnused(PDO $pdo,array $prepared): void {
        // Also safe after confirmed rollback; never call for an unknown outcome.
        $query=$pdo->prepare('SELECT 1 FROM ticket_attachments WHERE storage_key=?');
        $removed=false;
        try {
            foreach($prepared as $f){
                if (!$query->execute([$f['storage_key']])) throw new RuntimeException('Cannot verify prepared attachment reference');
                $used=$query->fetchColumn();$query->closeCursor();
                if ($used!==false) continue;
                $path=$this->root.'/'.$f['storage_key'];
                if (!@unlink($path)) throw new RuntimeException('Cannot discard unused prepared attachment');
                $removed=true;
            }
        } finally { if($removed)$this->syncDirectory(); }
    }
    // Only metadata is written inside BEGIN IMMEDIATE. No file copying or hashing.
    public function persist(PDO $pdo,int $message,array $files,int $now): void {
        if(!$files)return;
        $insert=$pdo->prepare('INSERT INTO ticket_attachments(message_id,storage_key,original_name,mime_type,size_bytes,sha256,created_at) VALUES(?,?,?,?,?,?,?)');
        foreach($files as $f){
            $key=$f['storage_key']??null;
            if(!is_string($key)||!preg_match('/\A[a-f0-9]{64}\z/',$key))throw new RuntimeException('Attachment not prepared');
            $insert->execute([$message,$key,$f['name'],$f['mime'],$f['size'],$f['sha256'],$now]);
        }
    }
    public function read(array $row): string {
        $key=$row['storage_key'];
        if(!is_string($key)||!preg_match('/\A[a-f0-9]{64}\z/',$key))throw new RuntimeException('Invalid stored attachment key');
        $path=$this->root.'/'.$key;
        if(is_link($path)||!is_file($path)||(int)$row['size_bytes']!==filesize($path))throw new RuntimeException('Attachment unavailable');
        $body=file_get_contents($path,false,null,0,(int)$row['size_bytes']+1);
        if($body===false||strlen($body)!==(int)$row['size_bytes']||!hash_equals($row['sha256'],hash('sha256',$body)))throw new RuntimeException('Attachment integrity failure');
        return $body;
    }
}
