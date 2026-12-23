<?php
declare(strict_types=1);
namespace ServiceDesk\Security;

use ServiceDesk\Core\Request;

/** Root-owned, portable settings; never includes passwords or reads secret files. */
final class AdConfig
{
    public const DEFAULTS = [
        'enabled'=>false, 'password_login_enabled'=>false,
        'kerberos_enabled'=>false, 'kerberos_host'=>'', 'kerberos_generation'=>'',
        'servers'=>[], 'realm'=>'', 'base_dn'=>'', 'domain_guid'=>'',
        'allowed_group_guid'=>'', 'bind_identity'=>'', 'bind_password_file'=>'', 'ca_file'=>'',
        'allowed_hosts'=>[], 'allowed_networks'=>[], 'connect_timeout'=>3, 'search_timeout'=>5,
    ];
    public static function guid(string $value): bool
    {
        return preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $value) === 1
            && $value !== '00000000-0000-0000-0000-000000000000';
    }
    public static function bytes(string $guid): string
    {
        if (!self::guid($guid)) throw new \RuntimeException('Invalid directory GUID');
        $parts=explode('-', $guid);
        return strrev(hex2bin($parts[0])).strrev(hex2bin($parts[1])).strrev(hex2bin($parts[2])).hex2bin($parts[3].$parts[4]);
    }
    public static function formatGuid(string $bytes): string
    {
        if (strlen($bytes)!==16) throw new \RuntimeException('Invalid binary GUID');
        return bin2hex(strrev(substr($bytes,0,4))).'-'.bin2hex(strrev(substr($bytes,4,2))).'-'.bin2hex(strrev(substr($bytes,6,2))).'-'.bin2hex(substr($bytes,8,2)).'-'.bin2hex(substr($bytes,10,6));
    }
    public static function escape(string $value): string
    {
        // Escape every byte, including NUL and non-ASCII, as RFC4515 hex.
        return implode('',array_map(static fn(string $b):string=>'\\'.$b,str_split(bin2hex($value),2)));
    }
    private static function host(string $s): bool
    {
        return strlen($s)<=253 && str_contains($s,'.') && filter_var($s,FILTER_VALIDATE_IP)===false
            && preg_match('/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/',$s)===1;
    }
    public static function validate(array $c): array
    {
        $a=$c['ad']??self::DEFAULTS;
        if(!is_array($a)||array_diff_key($a,self::DEFAULTS))throw new \RuntimeException('Invalid AD configuration');
        $a=array_replace(self::DEFAULTS,$a);
        foreach(['enabled','password_login_enabled','kerberos_enabled'] as $k)if(!is_bool($a[$k]))throw new \RuntimeException('Invalid AD switch');
        if($a['password_login_enabled']&&!$a['enabled'])throw new \RuntimeException('AD password login requires AD enabled');
        foreach(['realm','base_dn','domain_guid','allowed_group_guid','bind_identity','bind_password_file','ca_file'] as $k)
            if(!is_string($a[$k])||strlen($a[$k])>1024||preg_match('/[\x00-\x1f\x7f]/',$a[$k]))throw new \RuntimeException('Invalid AD text configuration');
        foreach(['servers','allowed_hosts','allowed_networks'] as $k){
            if(!is_array($a[$k])||!array_is_list($a[$k])||count($a[$k])>32)throw new \RuntimeException('Invalid AD list');
            foreach($a[$k] as $v)if(!is_string($v)||strlen($v)>260)throw new \RuntimeException('Invalid AD list entry');
            if(count(array_unique($a[$k]))!==count($a[$k]))throw new \RuntimeException('Duplicate AD list entry');
        }
        if(count($a['servers'])>4)throw new \RuntimeException('Too many AD servers');
        foreach($a['servers'] as $uri){if(!preg_match('#\Aldaps://([^:/]+):636\z#D',$uri,$m)||!self::host($m[1]))throw new \RuntimeException('Only LDAPS FQDN port 636 allowed');}
        foreach($a['allowed_hosts'] as $h)if(!self::host($h)||!in_array($h,$c['allowed_hosts']??[],true))throw new \RuntimeException('Invalid AD host allowlist');
        foreach($a['allowed_networks'] as $n){$parts=explode('/',$n,2);$ip=$parts[0];if(count($parts)!==2||!preg_match('/\A[1-9][0-9]{0,2}\z/',$parts[1])||!ApiAccess::contains($ip,$n)||filter_var($ip,FILTER_VALIDATE_IP)===false)throw new \RuntimeException('Invalid AD CIDR');}
        foreach(['connect_timeout','search_timeout'] as $k)if(!is_int($a[$k])||$a[$k]<1||$a[$k]>10)throw new \RuntimeException('Invalid AD timeout');
        foreach(['domain_guid','allowed_group_guid'] as $k)if($a[$k]!==''&&!self::guid($a[$k]))throw new \RuntimeException('Invalid AD GUID configuration');
        if($a['realm']!==''&&!self::host($a['realm']))throw new \RuntimeException('Invalid AD realm');
        if($a['base_dn']!==''&&strcasecmp($a['base_dn'],implode(',',array_map(static fn($v)=>'DC='.$v,explode('.',$a['realm']))))!==0)throw new \RuntimeException('AD base DN must match realm');
        if($a['bind_identity']!==''&&(!preg_match('/\A[^@\s\\\\]+@[^@\s\\\\]+\z/u',$a['bind_identity'])||!str_ends_with(strtolower($a['bind_identity']),'@'.$a['realm'])))throw new \RuntimeException('Invalid AD service principal');
        foreach(['bind_password_file','ca_file'] as $k)if($a[$k]!==''&&(!preg_match('#\A/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\z#D',$a[$k])||preg_match('#/(?:\.\.?)(?:/|$)#',$a[$k])))throw new \RuntimeException('Invalid AD file path');
        if($a['enabled']){
            foreach(['servers','realm','base_dn','domain_guid','allowed_group_guid','bind_identity','bind_password_file','ca_file','allowed_hosts','allowed_networks'] as $k)if(!$a[$k])throw new \RuntimeException('Incomplete AD configuration');
            if($a['ca_file']===$a['bind_password_file'])throw new \RuntimeException('AD CA and password files must differ');
            if(($c['require_https']??false)!==true)throw new \RuntimeException('AD requires HTTPS');
        }
        if (!is_string($a['kerberos_host']) || ($a['kerberos_host']!=='' && !in_array($a['kerberos_host'],$a['allowed_hosts'],true))) throw new \RuntimeException('Invalid Kerberos host');
        if (!is_string($a['kerberos_generation']) || ($a['kerberos_generation']!=='' && !preg_match('/\A[a-f0-9]{32}\z/',$a['kerberos_generation']))) throw new \RuntimeException('Invalid Kerberos generation');
        if ($a['kerberos_enabled'] && (!$a['enabled'] || !$a['password_login_enabled'] || $a['kerberos_host']==='' || $a['kerberos_generation']==='')) throw new \RuntimeException('Incomplete Kerberos configuration');
        return $a;
    }
    public static function kerberosGeneration(array $a,?Request $r):?string
    {
        return ($a['kerberos_enabled']??false) && ($a['password_login_enabled']??false) && self::allowed($a,$r) && $r->host===$a['kerberos_host'] ? $a['kerberos_generation'] : null;
    }
    public static function allowed(array $a,?Request $r):bool
    {return $r!==null&&ApiAccess::allowed($r,$a);}
    /** Exact qualified account syntax, shared by authentication and TOTP labels. */
    public static function validQualifiedLogin(string $input,string $realm):bool
    {
        if(strlen($input)>384||preg_match('//u',$input)!==1||!self::host($realm))return false;
        $parts=explode('@',$input);
        return count($parts)===2&&strtolower($parts[1])===$realm&&preg_match('/\A[\p{L}\p{N}._-]{1,64}\z/u',$parts[0])===1;
    }
    public static function principal(array $a,string $input):?string
    {
        if(strlen($input)>384||preg_match('//u',$input)!==1)return null;
        $input=trim($input);
        if(!self::validQualifiedLogin($input,$a['realm']))return null;
        $parts=explode('@',$input);
        // mbstring is already a required application extension.
        return preg_match('/\A[\x00-\x7f]+\z/',$parts[0])?strtolower($parts[0]):mb_strtolower($parts[0],'UTF-8');
    }
    public static function validPassword(string $s):bool
    {return $s!==''&&strlen($s)<=1024&&!str_contains($s,"\0")&&preg_match('//u',$s)===1;}
}
