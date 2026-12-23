<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
use PDO;
use ServiceDesk\Core\Request;
use ServiceDesk\Security\AdConfig;

final class AdIdentityService
{
    public const NO_LOCAL_PASSWORD='!ad-managed';
    /** Only cache positive lookups within this request, never across sessions or processes. */
    private array $verified=[];
    public function __construct(private readonly PDO $db,private readonly array $config,private readonly AdDirectory $directory){}
    public function enabledFor(?Request $request):bool
    {return $this->config['password_login_enabled']&&AdConfig::allowed($this->config,$request);}
    public function principal(string $login):?string{return AdConfig::principal($this->config,$login);}
    public function mapping(int $id):?array
    {
        $stmt=$this->db->prepare('SELECT domain_guid,object_guid,directory_login,credential_epoch FROM ad_identities WHERE user_id=?');$stmt->execute([$id]);
        $row=$stmt->fetch(PDO::FETCH_ASSOC);return $row===false?null:$row;
    }
    public function authenticate(string $sam,string $password,?Request $r):?array
    {
        if(!$this->enabledFor($r)||!AdConfig::validPassword($password))return null;
        try{$person=$this->directory->authenticate($sam,$password);}
        catch(AdDenied $e){$this->deny($e->guid);return null;}
        if($person===null)return null;
        // Do not accept a differently named identity returned after a rename/race.
        if(AdConfig::principal($this->config,$person['sam'].'@'.$this->config['realm'])!==$sam||!AdConfig::guid($person['guid']))return null;
        return $this->provision($person);
    }
    public function kerberosGeneration(?Request $r):?string
    {return AdConfig::kerberosGeneration($this->config,$r);}
    public function kerberosIdentity(array $proof,Request $r):?array
    {
        $generation=$this->kerberosGeneration($r);
        if($generation===null||!($this->directory instanceof KerberosDirectory))return null;
        if(!is_string($proof['sid']??null)||!\ServiceDesk\Security\KerberosAcceptor::validSid($proof['sid'])||!is_int($proof['auth_filetime']??null)||!is_string($proof['principal']??null)||AdConfig::principal($this->config,$proof['principal'])===null)return null;
        try{$person=$this->directory->lookupSid($proof['sid']);}
        catch(AdDenied $e){$this->deny($e->guid);return null;}
        if($person===null||($person['sid']??null)!==$proof['sid']||!is_string($person['guid']??null)||!AdConfig::guid($person['guid'])||AdConfig::principal($this->config,($person['sam']??'').'@'.$this->config['realm'])===null)return null;
        if(!self::validEpoch($person['pwd_last_set']??null)||$proof['auth_filetime']<=0)return null;
        if(self::compareEpoch((string)$proof['auth_filetime'],$person['pwd_last_set'])<=0){
            // A verified directory observation is useful even when this particular TGT is too old.
            // Only existing mappings can be advanced here; rejected proofs never provision accounts.
            $stmt=$this->db->prepare('SELECT user_id FROM ad_identities WHERE domain_guid=? AND object_guid=?');
            $stmt->execute([$this->config['domain_guid'],$person['guid']]);$existing=$stmt->fetchColumn();
            if($existing!==false&&($mapping=$this->mapping((int)$existing))!==null)$this->observe((int)$existing,-1,$mapping,$person);
            return null;
        }
        $id=$this->provision($person);
        return $id===null?null:$id+['kerberos_generation'=>$generation];
    }
    /** AD FILETIME is a canonical positive decimal. Compare strings, never floats. */
    public static function validEpoch(mixed $value):bool
    {return is_string($value)&&preg_match('/\A[1-9][0-9]{0,18}\z/',$value)===1;}
    public static function compareEpoch(string $a,string $b):int
    {
        if(!self::validEpoch($a)||!self::validEpoch($b))throw new \InvalidArgumentException('Invalid AD credential epoch');
        return (strlen($a)<=>strlen($b))?:strcmp($a,$b);
    }
    /** Latch an authoritative denial and invalidate every prior credential once.
     * Never invoke on transport errors, wrong passwords or a mere perimeter rejection.
     */
    private function deny(string $guid):void
    {
        if(!AdConfig::guid($guid))return;
        unset($this->verified[$guid]);
        $this->db->exec('BEGIN IMMEDIATE');
        try{
            $stmt=$this->db->prepare('SELECT a.user_id,a.directory_denied FROM ad_identities a JOIN users u ON u.id=a.user_id WHERE a.domain_guid=? AND a.object_guid=? AND u.password_hash=?');
            $stmt->execute([$this->config['domain_guid'],$guid,self::NO_LOCAL_PASSWORD]);$row=$stmt->fetch(PDO::FETCH_ASSOC);
            if($row!==false){
                $this->db->prepare('UPDATE ad_identities SET directory_denied=directory_denied+1,updated_at=? WHERE user_id=?')->execute([time(),$row['user_id']]);
                if((int)$row['directory_denied']===0)$this->db->prepare('UPDATE users SET auth_version=auth_version+1,updated_at=? WHERE id=?')->execute([time(),$row['user_id']]);
            }
            $this->db->exec('COMMIT');
        }catch(\Throwable $e){$this->db->exec('ROLLBACK');throw $e;}
    }
    private function provision(array $person):?array
    {
        if (!self::validEpoch($person['pwd_last_set']??null)) return null;
        $epoch=$person['pwd_last_set'];
        $domain=$this->config['domain_guid'];$guid=$person['guid'];$login=$person['sam'].'@'.$this->config['realm'];
        // Network I/O outside the SQLite write lock. Fence readmission against a
        // concurrent denial, password epoch advance or administrative revocation.
        $stmt=$this->db->prepare('SELECT u.id,u.auth_version,u.is_active,a.directory_denied FROM ad_identities a JOIN users u ON u.id=a.user_id WHERE a.domain_guid=? AND a.object_guid=?');
        $stmt->execute([$domain,$guid]);$before=$stmt->fetch(PDO::FETCH_ASSOC);$stmt->closeCursor();
        $readmit=$before!==false&&(int)$before['directory_denied']>0&&(int)$before['is_active']===1;
        if($readmit){
            $highest=$person;$disagree=false;$count=0;$unavailable=null;
            try{
                foreach($this->directory->readmissionObservations($guid) as $observed){
                    ++$count;
                    if($observed===null){$disagree=true;continue;}
                    if(($observed['guid']??null)!==$guid||!self::validEpoch($observed['pwd_last_set']??null))throw new AdUnavailable('Invalid readmission observation',false);
                    if($observed['pwd_last_set']!==$epoch)$disagree=true;
                    if(self::compareEpoch($observed['pwd_last_set'],$highest['pwd_last_set'])>0)$highest=$observed;
                }
            }catch(AdUnavailable $e){$unavailable=$e;}
            if($disagree||$unavailable!==null||$count===0){
                // Preserve a newer verified epoch even when readmission fails.
                if(($mapping=$this->mapping((int)$before['id']))!==null)$this->observe((int)$before['id'],-1,$mapping,$highest);
                if($disagree)$this->deny($guid);
                if($unavailable!==null)throw $unavailable;
                return null;
            }
        }
        $this->db->exec('BEGIN IMMEDIATE');
        try{
            $stmt=$this->db->prepare('SELECT u.id,u.auth_version,u.is_active,u.must_change_password,u.password_hash,a.credential_epoch,a.directory_denied FROM ad_identities a JOIN users u ON u.id=a.user_id WHERE a.domain_guid=? AND a.object_guid=?');
            $stmt->execute([$domain,$guid]);$row=$stmt->fetch(PDO::FETCH_ASSOC);
            if($row===false){
                // Synthetic internal login, not a local password identity. No linking by username.
                $internal='ad.'.substr(hash('sha256',$domain.':'.$guid),0,56);
                $stmt=$this->db->prepare('SELECT 1 FROM users WHERE login=?');$stmt->execute([$internal]);
                if($stmt->fetchColumn()!==false){$this->db->exec('COMMIT');return null;}
                $name=ProfileService::fullName($person['full_name']??null);
                $contacts=ProfileService::contactFields($person);
                if($name===null||$contacts===null){$this->db->exec('COMMIT');return null;}
                $stmt=$this->db->prepare("INSERT INTO users(login,password_hash,full_name,role,department,office,phone,email,created_at,updated_at) VALUES(?,?,?,'user',?,?,?,?,?,?)");
                $stmt->execute([$internal,self::NO_LOCAL_PASSWORD,$name,$contacts['department'],$contacts['office'],$contacts['phone'],$contacts['email'],time(),time()]);
                $id=(int)$this->db->lastInsertId();
                $stmt=$this->db->prepare('INSERT INTO ad_identities(user_id,domain_guid,object_guid,directory_login,credential_epoch,created_at,updated_at) VALUES(?,?,?,?,?,?,?)');
                $stmt->execute([$id,$domain,$guid,$login,$epoch,time(),time()]);
                $stmt=$this->db->prepare("INSERT INTO audit_log(actor_id,action,target_type,target_id,safe_details,created_at,request_id) VALUES(?,'ad.user.provisioned','user',?,?,?,?)");
                $stmt->execute([$id,$id,json_encode(['target_name'=>$login,'auth_source'=>'ad','new_role'=>'user'],JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE),time(),\ServiceDesk\Core\RequestId::current()]);
                $row=['id'=>$id,'auth_version'=>1,'is_active'=>1,'must_change_password'=>0,'password_hash'=>self::NO_LOCAL_PASSWORD];
            }else{
                if($row['password_hash']!==self::NO_LOCAL_PASSWORD||!self::validEpoch($row['credential_epoch'])||self::compareEpoch($epoch,$row['credential_epoch'])<0){$this->db->exec('COMMIT');return null;}
                // Do not admit a proof that raced a mapping creation/revocation.
                if($before===false||(int)$before['id']!==(int)$row['id']||(int)$before['auth_version']!==(int)$row['auth_version']||(int)$before['directory_denied']!==(int)$row['directory_denied']){$this->db->exec('COMMIT');return null;}
                if((int)$row['directory_denied']>0&&(int)$row['is_active']===1&&!$readmit){$this->db->exec('COMMIT');return null;}
                // Remember a newer verified epoch even for a locally disabled mapped account.
                // This does not reactivate it or alter its role/profile.
                if((int)$row['is_active']!==1||(int)$row['must_change_password']!==0){
                    if(self::compareEpoch($epoch,$row['credential_epoch'])>0){
                        $this->db->prepare('UPDATE ad_identities SET credential_epoch=?,updated_at=? WHERE user_id=?')->execute([$epoch,time(),$row['id']]);
                        $this->db->prepare('UPDATE users SET auth_version=auth_version+1,updated_at=? WHERE id=?')->execute([time(),$row['id']]);
                    }
                    $this->db->exec('COMMIT');return null;
                }
                // Update directory login on a verified rename. The locally edited profile is retained.
                if (self::compareEpoch($epoch,$row['credential_epoch'])>0) {
                    $stmt=$this->db->prepare('UPDATE users SET auth_version=auth_version+1,updated_at=? WHERE id=?');$stmt->execute([time(),$row['id']]);
                    $row['auth_version']=(int)$row['auth_version']+1;
                }
                if($readmit){
                    // A fresh proof plus agreement of every configured controller.
                    // The deny transition already invalidated all older versions.
                    $this->db->prepare('UPDATE ad_identities SET directory_denied=0,updated_at=? WHERE user_id=?')->execute([time(),$row['id']]);
                }
                $stmt=$this->db->prepare('UPDATE ad_identities SET directory_login=?,credential_epoch=?,updated_at=? WHERE user_id=? AND (directory_login<>? OR credential_epoch<>?)');
                $stmt->execute([$login,$epoch,time(),$row['id'],$login,$epoch]);
            }
            $this->db->exec('COMMIT');
            $this->verified[$guid]=$person;
            return ['user_id'=>(int)$row['id'],'auth_version'=>(int)$row['auth_version']];
        }catch(\Throwable $e){$this->db->exec('ROLLBACK');throw $e;}
    }
    /** Record a newer verified directory observation, but never authorize the old session.
     * Compare under the write lock against the latest mapping, not the pre-LDAP snapshot.
     */
    private function observe(int $id,int $version,array $mapping,array $person):bool
    {
        $epoch=$person['pwd_last_set']??null;
        if(($person['guid']??null)!==$mapping['object_guid']||!self::validEpoch($epoch))return false;
        $read=function()use($id,$mapping):array|false{
            $stmt=$this->db->prepare('SELECT a.credential_epoch,a.directory_denied,u.auth_version,u.is_active,u.must_change_password,u.password_hash FROM ad_identities a JOIN users u ON u.id=a.user_id WHERE a.user_id=? AND a.domain_guid=? AND a.object_guid=?');
            $stmt->execute([$id,$mapping['domain_guid'],$mapping['object_guid']]);return $stmt->fetch(PDO::FETCH_ASSOC);
        };
        $eligible=static fn(array|false $row):bool=>$row!==false&&self::validEpoch($row['credential_epoch'])&&$row['password_hash']===self::NO_LOCAL_PASSWORD;
        $sameSession=static fn(array $row):bool=>(int)$row['directory_denied']===0&&(int)$row['auth_version']===$version&&(int)$row['is_active']===1&&(int)$row['must_change_password']===0;
        $row=$read();if(!$eligible($row))return false;
        $cmp=self::compareEpoch($epoch,$row['credential_epoch']);
        if($cmp<=0)return $cmp===0&&$sameSession($row);
        $this->db->exec('BEGIN IMMEDIATE');
        try{
            $row=$read();$ok=false;
            if($eligible($row)){
                $cmp=self::compareEpoch($epoch,$row['credential_epoch']);
                if($cmp>0){
                    $this->db->prepare('UPDATE ad_identities SET credential_epoch=?,updated_at=? WHERE user_id=?')->execute([$epoch,time(),$id]);
                    $this->db->prepare('UPDATE users SET auth_version=auth_version+1,updated_at=? WHERE id=?')->execute([time(),$id]);
                    unset($this->verified[$mapping['object_guid']]);
                }elseif($cmp===0){$ok=$sameSession($row);}
            }
            $this->db->exec('COMMIT');return $ok;
        }catch(\Throwable $e){$this->db->exec('ROLLBACK');throw $e;}
    }
    public function current(array $user,?Request $r):?array
    {
        $mapping=$this->mapping((int)$user['id']);
        if($mapping===null){
            $stmt=$this->db->prepare('SELECT password_hash FROM users WHERE id=?');$stmt->execute([(int)$user['id']]);
            $hash=$stmt->fetchColumn();return $hash!==false&&$hash!==self::NO_LOCAL_PASSWORD?$user:null;
        }
        if(!AdConfig::allowed($this->config,$r)||$mapping['domain_guid']!==$this->config['domain_guid']||(int)$user['must_change_password']!==0)return null;
        // Password login stays enabled for AD reauthentication, including SSO identities.
        if(!$this->config['password_login_enabled'])return null;
        try{
            $guid=$mapping['object_guid'];
            $person=$this->verified[$guid]??$this->directory->lookup($guid);
            if($person===null){$this->deny($guid);return null;}
            if(!$this->observe((int)$user['id'],(int)$user['auth_version'],$mapping,$person))return null;
            $this->verified[$guid]=$person;
            return $user+['directory_login'=>$person['sam'].'@'.$this->config['realm'],'auth_source'=>'ad'];
        }catch(AdUnavailable){return null;}
    }
    public function reauthenticate(int $id,string $password,int $version):bool
    {
        $mapping=$this->mapping($id);
        if(!$mapping||!$this->config['enabled']||!$this->config['password_login_enabled']||$mapping['domain_guid']!==$this->config['domain_guid']||!AdConfig::validPassword($password))return false;
        // Authenticate on one verified DC and consume its epoch, not a boolean from a different replica.
        try{$person=$this->directory->reauthenticate($mapping['object_guid'],$password);}
        catch(AdDenied $e){$this->deny($e->guid);return false;}
        if($person===null)return false;
        return $this->observe($id,$version,$mapping,$person);
    }
}
