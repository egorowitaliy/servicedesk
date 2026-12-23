<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
use ServiceDesk\Security\AdConfig;

/** No LDAP writes. Transport failures fail closed; an authoritative denial is never retried. */
final readonly class LdapDirectory implements KerberosDirectory
{
    public function __construct(private array $config){}
    private function secret():string
    {
        $c=$this->config;
        if(!$c['enabled']||!extension_loaded('ldap')||!is_readable($c['ca_file'])||is_writable($c['ca_file'])||!is_readable($c['bind_password_file'])||is_writable($c['bind_password_file']))throw new AdUnavailable('AD credentials or LDAP extension unavailable');
        $password=@file_get_contents($c['bind_password_file'],false,null,0,1025);
        if(!is_string($password)||!AdConfig::validPassword($password))throw new AdUnavailable('AD credentials unavailable');
        if(!ldap_set_option(null,LDAP_OPT_X_TLS_CACERTFILE,$c['ca_file'])||!ldap_set_option(null,LDAP_OPT_X_TLS_REQUIRE_CERT,LDAP_OPT_X_TLS_DEMAND))throw new AdUnavailable('AD TLS configuration failed');
        if(defined('LDAP_OPT_X_TLS_PROTOCOL_MIN')&&defined('LDAP_OPT_X_TLS_PROTOCOL_TLS1_2')&&!ldap_set_option(null,LDAP_OPT_X_TLS_PROTOCOL_MIN,LDAP_OPT_X_TLS_PROTOCOL_TLS1_2))throw new AdUnavailable('AD TLS minimum failed');
        return $password;
    }
    private function connection(string $server):\LDAP\Connection
    {
        $ldap=@ldap_connect($server);
        if(!$ldap)throw new AdUnavailable('AD connection failed');
        if(!ldap_set_option($ldap,LDAP_OPT_PROTOCOL_VERSION,3)||!ldap_set_option($ldap,LDAP_OPT_REFERRALS,0)||!ldap_set_option($ldap,LDAP_OPT_NETWORK_TIMEOUT,$this->config['connect_timeout'])||!ldap_set_option($ldap,LDAP_OPT_TIMELIMIT,$this->config['search_timeout'])){
            ldap_unbind($ldap);throw new AdUnavailable('AD connection options failed');
        }
        if(defined('LDAP_OPT_TIMEOUT')&&!ldap_set_option($ldap,LDAP_OPT_TIMEOUT,$this->config['search_timeout'])){ldap_unbind($ldap);throw new AdUnavailable('AD request timeout failed');}
        return $ldap;
    }
    private function search(\LDAP\Connection $ldap,string $dn,string $filter,array $attrs,bool $base=false):?array
    {
        $result=$base?@ldap_read($ldap,$dn,$filter,$attrs,0,2,$this->config['search_timeout']):@ldap_search($ldap,$dn,$filter,$attrs,0,2,$this->config['search_timeout']);
        if($result===false){if(ldap_errno($ldap)===32)return null;throw new AdUnavailable('AD search failed');}
        try{
            $code=0;if(!ldap_parse_result($ldap,$result,$code)||$code!==0)throw new AdUnavailable('AD search incomplete');
            $entries=ldap_get_entries($ldap,$result);
            if(!is_array($entries)||$entries['count']>1)throw new AdUnavailable('AD search is ambiguous');
            return $entries['count']===1?$entries[0]:null;
        }finally{ldap_free_result($result);}
    }
    private function scope(\LDAP\Connection $ldap):array
    {
        $c=$this->config;
        $domain=$this->search($ldap,$c['base_dn'],'(objectClass=domainDNS)',['objectGUID'],true);
        if(($domain['objectguid'][0]??null)!==AdConfig::bytes($c['domain_guid']))throw new AdUnavailable('AD namespace mismatch',false);
        $group=$this->search($ldap,$c['base_dn'],'(&(objectClass=group)(objectGUID='.AdConfig::escape(AdConfig::bytes($c['allowed_group_guid'])).'))',['objectGUID','objectSid','groupType','member']);
        if(!$group||($group['objectguid'][0]??null)!==AdConfig::bytes($c['allowed_group_guid'])||!isset($group['objectsid'][0],$group['grouptype'][0])||(((int)$group['grouptype'][0])&0x80000000)===0)throw new AdUnavailable('AD allowed security group unavailable',false);
        return $group;
    }
    private function person(\LDAP\Connection $ldap,array $group,string $selector,?string $dn=null,bool $reportDenial=false):?array
    {
        $filter='(&(objectCategory=person)(objectClass=user)(sAMAccountType=805306368)'.$selector.')';
        $entry=$this->search($ldap,$dn??$this->config['base_dn'],$filter,['objectGUID','objectSid','sAMAccountName','displayName','department','telephoneNumber','physicalDeliveryOfficeName','mail','userAccountControl','msDS-User-Account-Control-Computed','accountExpires','pwdLastSet'],$dn!==null);
        if($entry===null)return null;
        $guid=$entry['objectguid'][0]??'';$sam=$entry['samaccountname'][0]??'';
        if(strlen($guid)!==16||AdConfig::principal($this->config,$sam.'@'.$this->config['realm'])===null)throw new AdUnavailable('AD identity attributes unavailable');
        foreach(['useraccountcontrol','msds-user-account-control-computed','accountexpires','pwdlastset'] as $k)if(!isset($entry[$k][0])||!preg_match('/\A[0-9]{1,19}\z/',$entry[$k][0]))throw new AdUnavailable('AD account state unavailable');
        if($entry['pwdlastset'][0]!=='0'&&!AdIdentityService::validEpoch($entry['pwdlastset'][0]))throw new AdUnavailable('AD credential epoch unavailable');
        $expires=(int)$entry['accountexpires'][0];
        $denied=static function()use($reportDenial,$guid):?array{if($reportDenial)throw new AdDenied(AdConfig::formatGuid($guid));return null;};
        if(((int)$entry['useraccountcontrol'][0]&2)!==0||((int)$entry['msds-user-account-control-computed'][0]&(16|0x800000))!==0||(int)$entry['pwdlastset'][0]===0||($expires!==0&&$expires<=time()*10000000+116444736000000000))return $denied();
        // Constructed security SID set covers nested groups and primary group.
        $tokens=$this->search($ldap,$entry['dn'],'(objectGUID='.AdConfig::escape($guid).')',['tokenGroups'],true);
        if(!isset($tokens['tokengroups']['count']))throw new AdUnavailable('AD effective membership unavailable');
        $member=false;
        for($i=0;$i<$tokens['tokengroups']['count'];$i++)if($tokens['tokengroups'][$i]===$group['objectsid'][0]){$member=true;break;}
        if(!$member)return $denied();
        $fields=['department'=>'department','office'=>'physicaldeliveryofficename','phone'=>'telephonenumber','email'=>'mail'];$contacts=[];
        foreach($fields as $local=>$remote)$contacts[$local]=$entry[$remote][0]??'';
        $name=ProfileService::fullName($entry['displayname'][0]??'')??$sam;
        // Invalid optional contact fields are omitted individually, not injected into local profile.
        foreach($contacts as $key=>$v){$blank=array_fill_keys(array_keys($fields),'');$blank[$key]=$v;if(ProfileService::contactFields($blank)===null)$contacts[$key]='';}
        return ['guid'=>AdConfig::formatGuid($guid),'sam'=>$sam,'dn'=>$entry['dn'],'full_name'=>$name,'pwd_last_set'=>$entry['pwdlastset'][0],'sid'=>$entry['objectsid'][0]??'']+$contacts;
    }
    private function run(callable $fn,?array $only=null):mixed
    {
        $password=$this->secret();
        try{
            foreach($only??$this->config['servers'] as $server){
                $ldap=null;
                try{
                    $ldap=$this->connection($server);
                    if(!@ldap_bind($ldap,$this->config['bind_identity'],$password))throw new AdUnavailable('AD service bind failed');
                    $group=$this->scope($ldap);
                    return $fn($ldap,$group,$server);
                }catch(AdUnavailable $e){if(!$e->retryable)throw $e;}
                finally{if($ldap!==null)ldap_unbind($ldap);}
            }
        }finally{sodium_memzero($password);}
        throw new AdUnavailable('No verified AD controller available');
    }
    private function credential(string $server,array $identity,string $password):bool
    {
        if(!AdConfig::validPassword($password))return false;
        $ldap=$this->connection($server);
        try{
            if(@ldap_bind($ldap,$identity['dn'],$password)){
                // Verify the identity on the authenticated connection before accepting credentials.
                $entry=$this->search($ldap,$identity['dn'],'(objectGUID='.AdConfig::escape(AdConfig::bytes($identity['guid'])).')',['objectGUID'],true);
                return ($entry['objectguid'][0]??null)===AdConfig::bytes($identity['guid']);
            }
            // No second password attempt after a bind was sent, even on transport error.
            return false;
        }catch(AdUnavailable){return false;}
        finally{ldap_unbind($ldap);}
    }
    public function authenticate(string $sam,string $password):?array
    {
        if(!$this->config['password_login_enabled']||!AdConfig::validPassword($password))return null;
        return $this->run(function($ldap,$group,$server)use($sam,$password){
            $identity=$this->person($ldap,$group,'(sAMAccountName='.AdConfig::escape($sam).')',null,true);
            if(!$identity||!$this->credential($server,$identity,$password))return null;
            try{
                $after=$this->person($ldap,$group,'(objectGUID='.AdConfig::escape(AdConfig::bytes($identity['guid'])).')',null,true);
                if($after===null)throw new AdDenied($identity['guid']);
                return $after!==null&&$after['pwd_last_set']===$identity['pwd_last_set']?$after:null;
            }catch(AdUnavailable){return null;}
        });
    }
    public function lookupSid(string $sid):?array
    {
        if(!\ServiceDesk\Security\KerberosAcceptor::validSid($sid))return null;
        return $this->run(function($ldap,$group)use($sid){
            $domain=$this->search($ldap,$this->config['base_dn'],'(objectClass=domainDNS)',['objectGUID','objectSid'],true);
            $dsid=$domain['objectsid'][0]??'';
            if(($domain['objectguid'][0]??null)!==AdConfig::bytes($this->config['domain_guid'])||strlen($dsid)!==24||ord($dsid[1])!==4)throw new AdUnavailable('AD SID namespace unavailable',false);
            if(substr($dsid,2)!==substr($sid,2,22))return null;
            $person=$this->person($ldap,$group,'(objectSid='.AdConfig::escape($sid).')',null,true);
            return $person!==null&&($person['sid']??null)===$sid?$person:null;
        });
    }
    public function lookup(string $guid):?array
    {return $this->run(fn($ldap,$group)=>$this->person($ldap,$group,'(objectGUID='.AdConfig::escape(AdConfig::bytes($guid)).')'));}
    public function reauthenticate(string $guid,string $password):?array
    {
        if(!$this->config['password_login_enabled']||!AdConfig::validPassword($password))return null;
        return $this->run(function($ldap,$group,$server)use($guid,$password){
            $identity=$this->person($ldap,$group,'(objectGUID='.AdConfig::escape(AdConfig::bytes($guid)).')',null,true);
            if($identity===null)throw new AdDenied($guid);
            if(!$this->credential($server,$identity,$password))return null;
            try{
                $after=$this->person($ldap,$group,'(objectGUID='.AdConfig::escape(AdConfig::bytes($guid)).')',null,true);
                if($after===null)throw new AdDenied($guid);
                return $after!==null&&$after['pwd_last_set']===$identity['pwd_last_set']?$after:null;
            }catch(AdUnavailable){return null;}
        });
    }
    /** Do not use failover here: every explicitly configured controller must agree. */
    public function readmissionObservations(string $guid):iterable
    {
        if(!AdConfig::guid($guid)||!$this->config['servers'])throw new AdUnavailable('No configured readmission controllers',false);
        foreach($this->config['servers'] as $server){
            yield $this->run(fn($ldap,$group)=>$this->person($ldap,$group,'(objectGUID='.AdConfig::escape(AdConfig::bytes($guid)).')'),[$server]);
        }
    }
    public function diagnose():array
    {
        $out=[];
        foreach($this->config['servers'] as $server){
            $out[$server]=$this->run(function($ldap,$group){
                $members=$group['member']['count']??0;
                for($i=0;$i<min($members,100);$i++){
                   $identity=$this->person($ldap,$group,'(objectGUID=*)',$group['member'][$i]);
                    if($identity!==null)return ['direct_members'=>$members,'eligible_identity'=>true];
                }
                throw new AdUnavailable('No eligible direct employee sample');
            },[$server]);
        }
        return $out;
    }
}
