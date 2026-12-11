<?php
declare(strict_types=1);
namespace ServiceDesk\Security;

use RuntimeException;

final readonly class UploadBudget
{
    public function __construct(private string $directory) {}
    public function consume(int $user, array $uploads, int $maxMessageBytes, ?int $now=null): string
    {
        if (!$uploads) return 'ok';
        $errors=$uploads['files']['error']??null;
        if (array_keys($uploads)===['files'] && is_array($errors) && $errors && count(array_filter($errors,static fn($e)=>$e!==UPLOAD_ERR_NO_FILE))===0) return 'ok';
        if ($user<1 || $maxMessageBytes<1 || $maxMessageBytes>60*1024*1024) throw new RuntimeException('Invalid upload budget');
        $now??=time();
        $sizes=$uploads['files']['size']??null;
        $bytes=0;
        if (is_array($sizes) && count($sizes)<=1024) {
            foreach ($sizes as $size) {
                if (!is_int($size) || $size<0 || $size>$maxMessageBytes) {$bytes=$maxMessageBytes;break;}
                $bytes=min($maxMessageBytes,$bytes+$size);
            }
        } else $bytes=$maxMessageBytes;
        $path=$this->directory.'/upload-'.$user.'.limit';
        if (is_link($path)) throw new RuntimeException('Unsafe upload budget file');
        $f=fopen($path,'c+b');
        if ($f===false) throw new RuntimeException('Upload budget unavailable');
        try {
            if (!flock($f,LOCK_EX|LOCK_NB)) return 'busy';
            $st=fstat($f);
            if (!$st || ($st['mode']&0170000)!==0100000 || $st['nlink']!==1 || $st['size']>128) throw new RuntimeException('Unsafe upload budget');
            $raw=stream_get_contents($f,129);
            $state=$raw==='' ? null : json_decode($raw,true);
            if ($raw!=='' && (!is_array($state) || count($state)!==3 || !isset($state[0],$state[1],$state[2]) || !is_int($state[0]) || !is_int($state[1]) || !is_int($state[2]) || $state[1]<0 || $state[2]<0)) {
                // A torn counter is denied for a full minute before reinitialization.
                if ($st['mtime']>=$now-60) return 'busy';
                $state=null;
            }
            if ($state===null || $state[0]>$now || $now-$state[0]>=60) $state=[$now,0,0];
            if ($state[1]>=30 || $state[2]+$bytes>4*$maxMessageBytes) return 'rate';
            $state[1]++; $state[2]+=$bytes;
            $data=json_encode($state,JSON_THROW_ON_ERROR);
            if (!rewind($f) || fwrite($f,$data)!==strlen($data) || !ftruncate($f,strlen($data)) || !fflush($f)) throw new RuntimeException('Cannot persist upload budget');
            return 'ok';
        } finally {fclose($f);}
    }
}
