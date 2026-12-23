<?php
declare(strict_types=1);
namespace ServiceDesk\Security;

use ServiceDesk\Core\Request;
use ServiceDesk\Services\AdUnavailable;

/** Fixed, root-installed helper. Never accepts a client-supplied identity or command. */
final class KerberosAcceptor
{
    public const MAX_TOKEN=131072;
    private const BIN='/usr/local/bin/sd-gss-check';
    private const KEY='/run/servicedesk-kerberos/http.keytab';
    private const CONFIG='/run/servicedesk-kerberos/krb5.conf';
    private const CBT='/run/servicedesk-kerberos/tls-server-end-point';
    private const REPLAY='/run/servicedesk-kerberos-replay';
    private const VERSION='/opt/servicedesk-krb5/SOURCE-VERSION';

    public static function validSid(string $sid):bool
    {
        return strlen($sid)===28 && substr($sid,0,12)===hex2bin('010500000000000515000000') && substr($sid,24,4)!=="\0\0\0\0";
    }
    public static function token(mixed $authorization):?string
    {
        if(!is_string($authorization)||strlen($authorization)>4*intdiv(self::MAX_TOKEN+2,3)+10||!preg_match('/\ANegotiate ([A-Za-z0-9+\/]+={0,2})\z/iD',$authorization,$m))return null;
        $raw=base64_decode($m[1],true);
        return $raw!==false&&$raw!==''&&strlen($raw)<=self::MAX_TOKEN&&base64_encode($raw)===$m[1]?$raw:null;
    }
    public static function parse(string $output):?array
    {
        if(strlen($output)>2*self::MAX_TOKEN+4096||!str_ends_with($output,"\n"))return null;
        $lines=explode("\n",substr($output,0,-1));
        if(count($lines)!==8||array_shift($lines)!=='OK')return null;
        $v=[];
        foreach($lines as $line){$p=explode('=',$line,2);if(count($p)!==2||isset($v[$p[0]]))return null;$v[$p[0]]=$p[1];}
        if(array_keys($v)!==['principal_hex','reply_hex','sid_hex','auth_filetime','mutual','pac_logon_info_authenticated','channel_bound']||$v['channel_bound']!=='1'||$v['mutual']!=='1'||$v['pac_logon_info_authenticated']!=='1')return null;
        foreach(['principal_hex','reply_hex','sid_hex'] as $k)if($v[$k]===''||strlen($v[$k])%2||!ctype_xdigit($v[$k]))return null;
        $principal=hex2bin($v['principal_hex']);$reply=hex2bin($v['reply_hex']);$sid=hex2bin($v['sid_hex']);
        if(strlen($principal)>1024||preg_match('//u',$principal)!==1||preg_match('/[\x00-\x1f\x7f]/',$principal)||strlen($reply)>self::MAX_TOKEN||!self::validSid($sid))return null;
        if(!preg_match('/\A[1-9][0-9]{0,17}\z/',$v['auth_filetime']))return null;
        $stamp=(int)$v['auth_filetime'];
        if($stamp<116444736000000000||$stamp>(time()+300)*10000000+116444736000000000)return null;
        return ['principal'=>$principal,'reply'=>base64_encode($reply),'sid'=>$sid,'auth_filetime'=>$stamp];
    }
    /** Trusted deployment input, never a request header. */
    public static function bindingDigest(string $pin,string $host):?string
    {
        if(!preg_match('/\A([a-z0-9.-]+) (?:([a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128}))\n\z/D',$pin,$m)||$m[1]!==$host)return null;
        return $m[2];
    }
    private static function immutable(string $p):bool
    {
        return is_file($p)&&realpath($p)===$p&&fileowner($p)===0&&is_readable($p)&&!is_writable($p);
    }
    public function accept(Request $r,mixed $authorization):?array
    {
        $token=self::token($authorization);if($token===null)return null;
        if(!$r->secure||!preg_match('/\A[a-z0-9.-]+\z/',$r->host))return null;
        foreach([self::BIN,self::KEY,self::CONFIG,self::VERSION,self::CBT] as $path)if(!self::immutable($path))throw new AdUnavailable('Kerberos runtime unavailable');
        if(!is_executable(self::BIN)||trim((string)file_get_contents(self::VERSION))!=='MIT krb5 source 1.22.4 (upstream signed release)'||!is_dir(self::REPLAY)||realpath(self::REPLAY)!==self::REPLAY||(fileperms(self::REPLAY)&0777)!==0700||!is_writable(self::REPLAY)||!function_exists('proc_open'))throw new AdUnavailable('Kerberos runtime unavailable');
        // Realm is separately checked against configured AD realm by the identity service.
        $conf=@file_get_contents(self::CONFIG,false,null,0,16385);
        $realm=is_string($conf)&&strlen($conf)<=16384&&preg_match_all('/^\s*default_realm\s*=\s*([A-Z0-9.-]+)\s*$/m',$conf,$matches)===1?$matches[1][0]:null;
        if(!is_string($realm)||!preg_match('/\A[A-Z0-9.-]+\z/',$realm))throw new AdUnavailable('Kerberos realm unavailable');
        $pin=@file_get_contents(self::CBT,false,null,0,1025);
        $digest=is_string($pin)&&strlen($pin)<=1024?self::bindingDigest($pin,$r->host):null;
        if($digest===null||(fileperms(self::CBT)&0777)!==0440)throw new AdUnavailable('Kerberos channel binding unavailable');
        $target='HTTP/'.$r->host.'@'.$realm;
        $env=['LC_ALL'=>'C','KRB5_CONFIG'=>self::CONFIG,'KRB5_KTNAME'=>'FILE:'.self::KEY,'KRB5RCACHENAME'=>'dfl:','KRB5RCACHEDIR'=>self::REPLAY,'KRB5CCNAME'=>'MEMORY:sd-accept'];
        $process=@proc_open([self::BIN,'accept',$target,'FILE:'.self::KEY,$digest],[0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],$pipes,null,$env);
        if(!is_resource($process))throw new AdUnavailable('Kerberos helper unavailable');
        $out='';$offset=0;$code=null;$deadline=hrtime(true)+5_000_000_000;$finished=false;
        try{
            foreach($pipes as $pipe)stream_set_blocking($pipe,false);
            while(true){
                if(hrtime(true)>$deadline)throw new AdUnavailable('Kerberos helper timeout');
                if(isset($pipes[0])&&$offset===strlen($token)){fclose($pipes[0]);unset($pipes[0]);}
                $read=isset($pipes[1])?[$pipes[1]]:[];$write=isset($pipes[0])?[$pipes[0]]:[];$except=[];
                if($read||$write){
                    if(@stream_select($read,$write,$except,0,100000)===false)throw new AdUnavailable('Kerberos pipe unavailable');
                    if($write){$n=@fwrite($pipes[0],substr($token,$offset,8192));if($n===false){fclose($pipes[0]);unset($pipes[0]);}else $offset+=$n;}
                    if($read){$chunk=fread($pipes[1],8192);if($chunk===false)throw new AdUnavailable('Kerberos output unavailable');$out.=$chunk;if(strlen($out)>2*self::MAX_TOKEN+4096)throw new AdUnavailable('Kerberos output exceeded limit');if(feof($pipes[1])){fclose($pipes[1]);unset($pipes[1]);}}
                }else usleep(10000);
                $status=proc_get_status($process);
                if(!$status['running']){if($code===null)$code=$status['exitcode'];if(isset($pipes[0])){fclose($pipes[0]);unset($pipes[0]);}if(!isset($pipes[1])){$finished=true;break;}}
            }
        }finally{
            foreach($pipes as $pipe)fclose($pipe);
            if(!$finished)proc_terminate($process,9);
            $close=proc_close($process);
            if($code===null||$code<0)$code=$close;
        }
        if($code===1&&$out==='')return null;
        if($code!==0||$offset!==strlen($token))throw new AdUnavailable('Kerberos helper failed');
        $proof=self::parse($out);if($proof===null)throw new AdUnavailable('Invalid Kerberos helper output');
        if(!str_ends_with($proof['principal'],'@'.$realm))return null;
        return $proof;
    }
}
