<?php
declare(strict_types=1);
namespace ServiceDesk\Controllers;

use ServiceDesk\Core\{Request,RequestId,Response,View};
use ServiceDesk\Security\{ApiAccess,ApiConfig,ApiTokenStore,TwoFactorPolicy};

/** REST API v1. Does not read or establish PHP web sessions. */
final readonly class ApiController
{
    public const ROUTES=[
        '/api/v1/capabilities'=>'GET', '/api/v1/auth/login'=>'POST',
        '/api/v1/auth/totp'=>'POST', '/api/v1/auth/logout'=>'POST',
        '/api/v1/auth/kerberos'=>'POST',
        '/api/v1/me'=>'GET', '/api/v1/queues'=>'GET',
    ];
    public function __construct(private ControllerContext $ctx,private ApiTokenStore $store,
        private TwoFactorPolicy $policy,private array $control,private string $fingerprint) {}

    public static function error(string $code,int $status): Response
    {
        $r=Response::json(['error'=>['code'=>$code,'request_id'=>RequestId::current()]],$status)
            ->withHeader('X-Content-Type-Options','nosniff');
        return $status===401?$r->withHeader('WWW-Authenticate','Bearer realm="ServiceDesk"'):$r;
    }
    private static function data(array $data,int $status=200): Response
    {
        return Response::json(['data'=>$data],$status)->withHeader('X-Content-Type-Options','nosniff');
    }
    public static function dispatch(Request $r,array $config,View $view,array $server): Response
    {
        // Root configuration is checked before any API DB or session is opened.
        $ceiling=ApiConfig::validate($config);
        if (!$r->hasValidPath() || !ApiAccess::allowed($r,$ceiling)) return self::error('not_found',404);
        $ctx=new ControllerContext($config,$view);
        $control=$ctx->apiSettings->read();
        if (!$control['enabled']) return self::error('not_found',404);
        if($r->path==='/api/v1/auth/kerberos'&&$ctx->ad->kerberosGeneration($r)===null)return self::error('not_found',404);
        $ticketRoute=ApiTicketController::route($r->path);
        if (!isset(self::ROUTES[$r->path]) && $ticketRoute===null) return self::error('not_found',404);
        $methods=$ticketRoute!==null?$ticketRoute[2]:[self::ROUTES[$r->path]];
        if (!in_array($r->method,$methods,true)) return self::error('method_not_allowed',405)->withHeader('Allow',implode(', ',$methods));
        if ($ticketRoute===null && str_contains((string)($server['REQUEST_URI']??''),'?')) return self::error('invalid_request',400);
        $api=new self($ctx,new ApiTokenStore(APP_ROOT.ApiTokenStore::RELATIVE_PATH),ApiConfig::policy($config),$control,ApiConfig::fingerprint($config));
        return $api->handle($r,$server);
    }
    private function blocked(Request $r,array $result=[]): ?Response
    {
        $until=max((int)($result['blocked_until']??0),$this->ctx->ipBan->blockedUntil($r->ip));
        if ($until<=time() && ($result['status']??null)!=='blocked') return null;
        $response=self::error('rate_limited',429)->withHeader('Retry-After',(string)max(1,$until-time()));
        if ($this->ctx->edgeBanEvents&&($result['ip_ban_created']??false)===true) $response=$response->withHeader('X-ServiceDesk-Event','ip-ban');
        return $response;
    }
    private static function busy(): Response {return self::error('busy',429)->withHeader('Retry-After','1');}
    private function currentControl(): bool
    {
        $s=$this->ctx->apiSettings->read();
        return $s['enabled']&&hash_equals($this->control['generation'],$s['generation']);
    }
    private static function parseBody(array $server,array $keys): array|Response
    {
        $type=strtolower(trim(explode(';',(string)($server['CONTENT_TYPE']??''),2)[0]));
        if ($type!=='application/json') return self::error('unsupported_media_type',415);
        if ((int)($server['CONTENT_LENGTH']??0)>8192) return self::error('payload_too_large',413);
        $raw=file_get_contents('php://input',false,null,0,8193);
        if (!is_string($raw)) return self::error('invalid_request',400);
        return self::decodeAuthJson($raw,$keys);
    }
    public static function decodeAuthJson(string $raw,array $keys): array|Response
    {
        if (strlen($raw)>8192) return self::error('payload_too_large',413);
        try {$object=json_decode($raw,false,8,JSON_THROW_ON_ERROR);} catch(\JsonException){return self::error('invalid_json',400);}
        if (!$object instanceof \stdClass) return self::error('invalid_request',400);
        $a=get_object_vars($object);
        if(ApiTicketController::memberCount($raw)!==count($a))return self::error('invalid_request',400);
        if (count($a)!==count($keys)||array_diff(array_keys($a),$keys)||array_diff($keys,array_keys($a))) return self::error('invalid_request',400);
        foreach($a as $value) if(!is_string($value)||strlen($value)>4096) return self::error('invalid_request',400);
        return $a;
    }
    private function kerberosFingerprint(string $generation):string
    {return hash('sha256','kerberos:'.$this->fingerprint.':'.$generation);}
    private function credentialFingerprint(array $identity):string
    {return isset($identity['kerberos_generation'])?$this->kerberosFingerprint($identity['kerberos_generation']):$this->fingerprint;}
    private function identity(array $row,?Request $r=null):array
    {
        $id=['user_id'=>(int)$row['user_id'],'auth_version'=>(int)$row['auth_version']];
        if(isset($row['kerberos_generation']))$id['kerberos_generation']=$row['kerberos_generation'];
        elseif(isset($row['fingerprint'])&&$row['fingerprint']!==$this->fingerprint){
            $gen=$this->ctx->ad->kerberosGeneration($r);
            if($gen!==null&&hash_equals($this->kerberosFingerprint($gen),$row['fingerprint']))$id['kerberos_generation']=$gen;
            else throw new \RuntimeException('Unexpected API credential fingerprint');
        }
        return $id;
    }
    private function findCredential(mixed $token,string $kind,Request $r,bool $consume=false):?array
    {
        $row=$this->store->find($token,$kind,$r,$this->control['generation'],$this->fingerprint,$consume);
        if($row!==null)return $row;
        $gen=$this->ctx->ad->kerberosGeneration($r);
        return $gen===null?null:$this->store->find($token,$kind,$r,$this->control['generation'],$this->kerberosFingerprint($gen),$consume);
    }
    private function user(array $identity, Request $r): ?array
    {
        $user=$this->ctx->auth->currentUser($identity,$r);
        return $user===null||(int)$user['must_change_password']!==0?null:$user;
    }
    private function decision(array $user,Request $r): ?string
    {
        $enabled=$this->ctx->twoFactor->isEnabled((int)$user['id'],(int)$user['auth_version']);
        return $enabled===null?null:$this->policy->decision($user['role'],$enabled,$r->ip);
    }
    private function permitted(array $user,string $method,Request $r): bool
    {
        $enabled=$this->ctx->twoFactor->isEnabled((int)$user['id'],(int)$user['auth_version']);
        if($enabled===null)return false;
        $d=$this->policy->decision($user['role'],$enabled,$r->ip);
        return match($method){'password'=>$d==='password_only','trusted_network'=>$d==='trusted_network','two_factor'=>$enabled&&$d!=='enroll',default=>false};
    }
    private function finish(Request $r,array $identity,string $method): Response
    {
        if(($b=$this->blocked($r))!==null)return $b;
        $u=$this->user($identity,$r);
        if($u===null||!$this->permitted($u,$method,$r)||!$this->currentControl())return self::error('authentication_expired',401);
        if(!$this->ctx->users->completeLogin((int)$u['id'],(int)$u['auth_version']))return self::error('authentication_expired',401);
        $token=$this->store->issue('access',$identity,$r,$this->control['generation'],$this->credentialFingerprint($identity),$method,$this->control['ttl']);
        if($token===null)return self::error('credential_limit',429)->withHeader('Retry-After','60');
        // A concurrent account/policy/ban change must not complete authentication.
        $u=$this->user($identity,$r);$b=$this->blocked($r);
        if($u===null||$b!==null||!$this->currentControl()||!$this->permitted($u,$method,$r)){
            $this->store->revoke($token);return $b??self::error('authentication_expired',401);
        }
        $this->ctx->log->write('API_LOGIN_SUCCESS',$r->ip,(int)$u['id']);
        return self::data(['access_token'=>$token,'token_type'=>'Bearer','expires_in'=>$this->control['ttl']]);
    }
    private function login(Request $r,array $post): Response
    {
        return $this->afterProof($r,$this->ctx->auth->authenticate($r->ip,$post['login'],$post['password'],$r));
    }
    private function afterProof(Request $r,array $result):Response
    {
        if(($b=$this->blocked($r,$result))!==null)return $b;
        if($result['status']==='busy')return self::busy();
        if($result['status']!=='ok')return self::error('invalid_credentials',401);
        $identity=$this->identity($result);$u=$this->ctx->auth->currentUser($identity,$r);
        if($u===null)return self::error('authentication_expired',401);
        if((int)$u['must_change_password']!==0)return self::error('password_change_required',403);
        if(!$this->currentControl())return self::error('not_found',404);
        $d=$this->decision($u,$r);
        if($d==='password_only')return $this->finish($r,$identity,'password');
        if($d==='trusted_network')return $this->finish($r,$identity,'trusted_network');
        if($d==='enroll')return self::error('totp_enrollment_required',403);
        if($d!=='challenge')return self::error('authentication_expired',401);
        $ttl=$this->policy->challengeTimeout();
        $token=$this->store->issue('challenge',$identity,$r,$this->control['generation'],$this->credentialFingerprint($identity),'pending',$ttl);
        if($token===null)return self::error('credential_limit',429)->withHeader('Retry-After','60');
        return self::data(['challenge_required'=>true,'challenge_token'=>$token,'expires_in'=>$ttl],202);
    }
    private function factor(Request $r,array $post): Response
    {
        // One-use challenge, including failed attempts. A fresh password login is required to retry.
        $row=$this->findCredential($post['challenge_token'],'challenge',$r,true);
        if($row===null)return self::error('invalid_challenge',401);
        $id=$this->identity($row,$r);$u=$this->user($id,$r);
        if($u===null||$this->decision($u,$r)!=='challenge'||!$this->currentControl())return self::error('authentication_expired',401);
        $result=$this->ctx->factorAttempt->verify($r->ip,$id['user_id'],$id['auth_version'],$post['code']);
        if(($b=$this->blocked($r,$result))!==null)return $b;
        if($result['status']==='busy')return self::busy();
        if($result['status']!=='ok')return self::error('invalid_factor',401);
        return $this->finish($r,$id,'two_factor');
    }
    private static function bearer(array $server): ?string
    {
        $a=$server['HTTP_AUTHORIZATION']??null;
        return is_string($a)&&preg_match('/\ABearer ([a-f0-9]{64})\z/i',$a,$m)===1
            &&preg_match('/\A[a-f0-9]{64}\z/',$m[1])===1?$m[1]:null;
    }
    public function handle(Request $r,array $server): Response
    {
        if(!$this->currentControl())return self::error('not_found',404);
        if(($b=$this->blocked($r))!==null)return $b;
        if($r->path==='/api/v1/capabilities'){
            $methods=$this->ctx->ad->enabledFor($r)?['password','totp','ad_password']:['password','totp'];
            $routes=self::ROUTES+ApiTicketController::ROUTES;
            if($this->ctx->ad->kerberosGeneration($r)!==null)$methods[]='kerberos';else unset($routes['/api/v1/auth/kerberos']);
            return self::data(['version'=>'1','service_version'=>APP_VERSION,'auth_methods'=>$methods,'token_type'=>'Bearer','token_ttl'=>$this->control['ttl'],'challenge_ttl'=>$this->policy->challengeTimeout(),'routes'=>$routes,'attachments'=>$this->ctx->attachments->uploadOptions()]);
        }
        if($r->path==='/api/v1/auth/kerberos'){
            $body=self::parseBody($server,[]);if($body instanceof Response)return $body;
            $authorization=$server['HTTP_AUTHORIZATION']??null;
            if($authorization===null||$authorization==='')return self::error('negotiate_required',401)->withHeader('WWW-Authenticate','Negotiate');
            $result=$this->ctx->auth->authenticateKerberos($r,$authorization);
            $response=$this->afterProof($r,$result);
            return isset($result['negotiate_reply'])?$response->withHeader('WWW-Authenticate','Negotiate '.$result['negotiate_reply']):$response;
        }
        if($r->path==='/api/v1/auth/login'||$r->path==='/api/v1/auth/totp'){
            $login=$r->path==='/api/v1/auth/login';
            $body=self::parseBody($server,$login?['login','password']:['challenge_token','code']);
            if($body instanceof Response)return $body;
            return $login?$this->login($r,$body):$this->factor($r,$body);
        }
        $token=self::bearer($server);
        $row=$this->findCredential($token,'access',$r);
        if($row===null)return self::error('invalid_token',401);
        $u=$this->user($this->identity($row,$r),$r);
        if($u===null||!$this->permitted($u,$row['method'],$r)||!$this->currentControl()){
            $this->store->revoke($token);return self::error('invalid_token',401);
        }
        if($r->path==='/api/v1/auth/logout'){
            $body=self::parseBody($server,[]);if($body instanceof Response)return $body;
            $this->store->revoke($token);$this->ctx->log->write('API_LOGOUT',$r->ip,(int)$u['id']);
            return self::data(['revoked'=>true]);
        }
        if($r->path==='/api/v1/me')return self::data(['id'=>(string)$u['id'],'login'=>$u['directory_login']??$u['login']]+array_intersect_key($u,array_flip(['full_name','role','department','office','phone','email','theme'])));
        if($r->path==='/api/v1/queues'){
            $data=$this->ctx->tickets->creationOptions($u);
            if($data['status']!=='ok')return self::error('invalid_token',401);
            return self::data(['queues'=>array_map(static fn(array $q):array=>['id'=>(string)$q['id'],'name'=>$q['name']],$data['queues'])]);
        }
        $route=ApiTicketController::route($r->path);
        if($route!==null)return (new ApiTicketController($this->ctx))->handle($r,$server,$u,$route);
        return self::error('not_found',404);
    }
}
