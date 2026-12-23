<?php
declare(strict_types=1);
namespace ServiceDesk\Controllers;

use ServiceDesk\Core\{Request,Response};
use ServiceDesk\Security\UploadBudget;
use ServiceDesk\Services\{AdminUserService,TicketClientContext};

/** Authenticated ticket transport. All ticket authorization and writes belong to TicketService. */
final readonly class ApiTicketController
{
    public const ROUTES = [
        '/api/v1/tickets'=>'GET, POST',
        '/api/v1/tickets/{id}'=>'GET',
        '/api/v1/tickets/{id}/messages'=>'GET, POST',
        '/api/v1/tickets/{id}/attachments'=>'POST',
        '/api/v1/attachments/{id}'=>'GET',
        '/api/v1/tickets/{id}/close'=>'POST',
        '/api/v1/tickets/{id}/reopen'=>'POST',
        '/api/v1/tickets/{id}/read'=>'POST',
    ];
    private const JSON_LIMIT = 65536;
    public function __construct(private ControllerContext $ctx) {}

    /** Strict path recognition. No leading zeroes, signed or overflowing identifiers. */
    public static function route(string $path): ?array
    {
        if ($path === '/api/v1/tickets') return ['tickets',0,['GET','POST']];
        if (preg_match('#\A/api/v1/tickets/([1-9][0-9]{0,18})(?:/(messages|attachments|close|reopen|read))?\z#D',$path,$m) === 1) {
            $id=AdminUserService::positiveInt($m[1]);
            if ($id===null) return null;
            $name=$m[2]??'detail';
            return [$name,$id,match($name){'detail'=>['GET'],'messages'=>['GET','POST'],default=>['POST']}];
        }
        if (preg_match('#\A/api/v1/attachments/([1-9][0-9]{0,18})\z#D',$path,$m)===1 && ($id=AdminUserService::positiveInt($m[1]))!==null) return ['download',$id,['GET']];
        return null;
    }
    private static function error(string $code,int $status): Response { return ApiController::error($code,$status); }
    private static function data(array $data,int $status=200): Response {
        return Response::json(['data'=>$data],$status)->withHeader('X-Content-Type-Options','nosniff');
    }
    private static function failure(string $status): Response {
        return match($status){
            'missing'=>self::error('not_found',404),
            'forbidden'=>self::error('forbidden',403),
            'conflict'=>self::error('conflict',409),
            'invalid_queue'=>self::error('invalid_queue',422),
            'invalid','invalid_operator'=>self::error('invalid_request',422),
            'attachment_invalid'=>self::error('attachment_invalid',422),
            'quota'=>self::error('attachment_quota',507),
            'busy'=>self::error('busy',429)->withHeader('Retry-After','1'),
            'rate'=>self::error('rate_limited',429)->withHeader('Retry-After','60'),
            default=>throw new \RuntimeException('Unexpected ticket service result'),
        };
    }
    /** Decode an explicit query allowlist, without PHP's bracket syntax or last-value wins. */
    public static function query(string $uri,array $keys): ?array
    {
        $parts=explode('?',$uri,2);
        if (count($parts)===1) return [];
        $raw=$parts[1];
        if ($raw==='' || strlen($raw)>4096 || !$keys) return null;
        $result=[];
        foreach(explode('&',$raw) as $pair){
            $kv=explode('=',$pair,2);
            if(count($kv)!==2 || preg_match('/%(?![0-9a-fA-F]{2})/',$pair)) return null;
            $key=urldecode($kv[0]);$value=urldecode($kv[1]);
            if (!in_array($key,$keys,true)||array_key_exists($key,$result)||preg_match('//u',$value)!==1||preg_match('/\p{Cc}/u',$value)!==0) return null;
            $result[$key]=$value;
        }
        return $result;
    }
    private static function keys(array $body,array $required,array $optional=[]): bool {
        if(array_diff($required,array_keys($body))||array_diff(array_keys($body),array_merge($required,$optional)))return false;
        foreach($body as $key=>$v)if($key!=='metadata'&&!is_string($v))return false;
        return true;
    }
    public static function memberCount(string $raw): ?int
    {
        // Scan complete JSON strings; json_decode has already checked syntax and escapes.
        if(preg_match_all('/"(?:[^"\\\\]++|\\\\.)*+"/s',$raw,$m,PREG_OFFSET_CAPTURE)===false)return null;
        $members=0;
        foreach($m[0] as [$token,$offset]){
            $end=$offset+strlen($token);
            while(isset($raw[$end])&&str_contains(" \t\r\n",$raw[$end]))++$end;
            if(($raw[$end]??'')===':')++$members;
        }
        return $members;
    }
    public static function jsonFields(string $raw,array $required,array $optional=[]): ?array
    {
        if(strlen($raw)>self::JSON_LIMIT) return null;
        try{$object=json_decode($raw,false,8,JSON_THROW_ON_ERROR);}catch(\JsonException){return null;}
        if(!$object instanceof \stdClass)return null;
        $body=get_object_vars($object);
        if(!self::keys($body,$required,$optional))return null;
        $members=count($body);
        if(array_key_exists('metadata',$body)){
            if(!$body['metadata'] instanceof \stdClass)return null;
            $metadata=TicketClientContext::normalize(get_object_vars($body['metadata']));
            if($metadata===null)return null;
            $members+=count($metadata);$body['metadata']=$metadata;
        }
        return self::memberCount($raw)===$members?$body:null;
    }
    public static function multipartMetadata(string $raw): ?array
    {
        if(strlen($raw)>24576)return null;
        try{$value=json_decode($raw,false,4,JSON_THROW_ON_ERROR);}catch(\JsonException){return null;}
        if(!$value instanceof \stdClass)return null;
        $values=get_object_vars($value);
        return self::memberCount($raw)===count($values)?TicketClientContext::normalize($values):null;
    }
    /** Accept JSON text or native multipart. File data never enters JSON or runtime token DB. */
    private function body(array $server,array $user,array $required,array $optional=[],bool $multipart=false): array|Response
    {
        $type=strtolower(trim(explode(';',(string)($server['CONTENT_TYPE']??''),2)[0]));
        if($type==='application/json'){
            if((int)($server['CONTENT_LENGTH']??0)>self::JSON_LIMIT)return self::error('payload_too_large',413);
            $raw=file_get_contents('php://input',false,null,0,self::JSON_LIMIT+1);
            if(!is_string($raw))return self::error('invalid_request',400);
            if(strlen($raw)>self::JSON_LIMIT)return self::error('payload_too_large',413);
            $body=self::jsonFields($raw,$required,$optional);
            return $body===null?self::error('invalid_request',400):[$body,[]];
        }
        if($type!=='multipart/form-data'||!$multipart)return self::error('unsupported_media_type',415);
        $limit=ini_parse_quantity((string)ini_get('post_max_size'));
        $options=$this->ctx->attachments->uploadOptions();
        if(!$options['enabled'])return self::error('attachments_disabled',403);
        $length=(int)($server['CONTENT_LENGTH']??0);
        if(($limit>0&&$length>$limit)||$length>$options['max_message_bytes']+65536)return self::error('payload_too_large',413);
        $body=$_POST;$uploads=$_FILES;
        if(!self::keys($body,array_merge($required,['upload_count']),$optional))return self::error('invalid_request',400);
        if(array_key_exists('metadata',$body)){
            if(!is_string($body['metadata'])||($metadata=self::multipartMetadata($body['metadata']))===null)return self::error('invalid_request',400);
            $body['metadata']=$metadata;
        }
        $count=$body['upload_count'];unset($body['upload_count']);
        if(!preg_match('/\A[1-9][0-9]?\z/',$count)||(int)$count>$options['max_files'])return self::error('attachment_invalid',422);
        $budget=(new UploadBudget(APP_ROOT.'/storage/cache/login-locks'))->consume((int)$user['id'],$uploads,$this->ctx->uploadBudgetBytes);
        if($budget!=='ok')return self::failure($budget);
        try{$files=$this->ctx->attachments->uploads($uploads,$count);}
        catch(\InvalidArgumentException){return self::error('attachment_invalid',422);}
        if(!$files)return self::error('attachment_invalid',422);
        return [$body,$files];
    }
    private static function ticket(array $row): array
    {
        $out=[];
        foreach(['id','author_id','queue_id','operator_id','revision'] as $k)$out[$k]=$row[$k]===null?null:(string)$row[$k];
        foreach(['subject','status','queue_name','author_name','operator_name'] as $k)$out[$k]=$row[$k];
        $out['queue_active']=(bool)$row['queue_active'];
        foreach(['created_at','updated_at','first_response_at','first_closed_at','closed_at'] as $k)$out[$k]=$row[$k]===null?null:(int)$row[$k];
        if(isset($row['unread']))$out['unread']=(int)$row['unread'];
        return $out;
    }
    private static function messages(array $rows): array
    {
        return array_map(static function(array $m):array{
            $files=array_map(static fn(array $f):array=>['id'=>(string)$f['id'],'original_name'=>$f['original_name'],'mime_type'=>$f['mime_type'],'size_bytes'=>(int)$f['size_bytes']],$m['attachments']);
            return ['id'=>(string)$m['id'],'author_id'=>(string)$m['author_id'],'author_name'=>$m['author_name_snapshot'],'author_role'=>$m['author_role_snapshot'],'body'=>$m['body'],'created_at'=>(int)$m['created_at'],'attachments'=>$files];
        },$rows);
    }
    private static function events(array $rows): array
    {
        return array_map(static function(array $e):array{
            $state=json_decode($e['new_values'],true,16,JSON_THROW_ON_ERROR);
            $state=array_intersect_key($state,array_flip(['status','queue_id','queue_name','operator_id','operator_name']));
            foreach(['queue_id','operator_id'] as $key)if(isset($state[$key]))$state[$key]=(string)$state[$key];
            return ['id'=>(string)$e['id'],'actor_name'=>$e['actor_name_snapshot'],'type'=>$e['type'],'comment'=>$e['comment'],'created_at'=>(int)$e['created_at'],'new_values'=>(object)$state];
        },$rows);
    }
    private static function cursor(mixed $v): ?int {return $v==='0'?0:AdminUserService::positiveInt($v);}
    public function handle(Request $r,array $server,array $user,array $route): Response
    {
        [$action,$id]=$route;
        $service=$this->ctx->tickets;
        $keys=match(true){$r->method!=='GET'=>[], $action==='tickets'=>['scope','status','queue','q','page','open','unread','from','to','author','assignee'], $action==='detail'=>['before_message','before_event'], $action==='messages'=>['before','after'],default=>[]};
        $q=self::query((string)($server['REQUEST_URI']??$r->path),$keys);
        if($q===null)return self::error('invalid_request',400);
        if($r->method==='GET'){
            if($action==='tickets'){
                $a=$service->listing($user,$q);
                return $a['status']!=='ok'?self::failure($a['status']):self::data(['tickets'=>array_map(self::ticket(...),$a['rows']),'page'=>$a['page'],'pages'=>$a['pages'],'total'=>$a['total'],'page_size'=>25]);
            }
            if($action==='download'){
                $a=$service->download($user,$id);
                if($a['status']!=='ok')return self::failure($a['status']);
                $file=$a['file'];
                return new Response(200,$a['body'],['Content-Type'=>$file['mime_type'],'Content-Length'=>(string)$file['size_bytes'],
                    'Content-Disposition'=>"attachment; filename=download.".match($file['mime_type']){'image/jpeg'=>'jpg','image/png'=>'png','application/pdf'=>'pdf'}."; filename*=UTF-8''".rawurlencode($file['original_name']),
                    'Cache-Control'=>'private, no-store','X-Content-Type-Options'=>'nosniff']);
            }
            if($action==='detail'){
                $m=self::cursor($q['before_message']??'0');$e=self::cursor($q['before_event']??'0');
                if($m===null||$e===null)return self::error('invalid_request',400);
                $a=$service->detail($user,$id,$m,$e);
                if($a['status']!=='ok')return self::failure($a['status']);
                return self::data(['ticket'=>self::ticket($a['ticket']),'actions'=>array_intersect_key($a['actions'],array_flip(['reply','close','reopen'])),
                    'messages'=>self::messages($a['messages']),'events'=>self::events($a['events']),
                    'source'=>$a['client_metadata']===null?'web':'api','metadata'=>(object)($a['client_metadata']??[]),
                    'before_message'=>(string)$a['message_before'],'before_event'=>(string)$a['event_before'],
                    'read_message'=>(string)$a['read_message'],'read_event'=>(string)$a['read_event'],'message_gap'=>(string)$a['message_gap'],'event_gap'=>(string)$a['event_gap']]);
            }
            if($action==='messages'){
                if(isset($q['before'],$q['after']))return self::error('invalid_request',400);
                $cursor=self::cursor($q['before']??$q['after']??'0');
                if($cursor===null||isset($q['before'])&&$cursor===0)return self::error('invalid_request',400);
                if(isset($q['after'])){
                    $a=$service->conversation($user,$id,$cursor,0);
                    if($a['status']!=='ok')return self::failure($a['status']);
                    $messages=self::messages($a['messages']);
                    return self::data(['messages'=>$messages,'before'=>'0','after'=>$messages?(string)$messages[array_key_last($messages)]['id']:(string)$cursor,'has_more'=>count($messages)===100]);
                }
                $a=$service->detail($user,$id,$cursor,0);
                if($a['status']!=='ok')return self::failure($a['status']);
                $messages=self::messages($a['messages']);
                return self::data(['messages'=>$messages,'before'=>(string)$a['message_before'],'after'=>$messages?(string)$messages[array_key_last($messages)]['id']:'0','has_more'=>$a['message_before']>0]);
            }
        }
        $fields=match($action){
            'tickets'=>[['queue_id','subject','body','create_key'],['metadata'],true],
            'messages'=>[['body','reply_key'],[],true],
            'attachments'=>[['reply_key'],[],true],
            'close'=>[['revision'],['comment'],false],
            'reopen'=>[['revision'],[],false],
            'read'=>[['message_id','event_id'],[],false],
            default=>throw new \RuntimeException('Unexpected ticket route'),
        };
        $input=$this->body($server,$user,...$fields);
        if($input instanceof Response)return $input;
        [$post,$files]=$input;
        if($action==='tickets'){
            $a=$service->create($user,$post,$files,$post['metadata']??[]);
            // PHP's Location header implicitly changes HTTP 200 into 302.
            // Return the stable resource ID in JSON for both creation and replay.
            return $a['status']!=='ok'?self::failure($a['status']):self::data(['id'=>(string)$a['id']],200);
        }
        if(in_array($action,['messages','attachments'],true)){
            if($action==='attachments'){
                if(!$files)return self::error('attachment_invalid',422);
                $post['body']='';
            }
            $a=$service->reply($user,$id,$post,$files);
            return $a['status']!=='ok'?self::failure($a['status']):self::data(['message_id'=>(string)$a['message_id']]);
        }
        if($action==='read'){
            $m=self::cursor($post['message_id']);$e=self::cursor($post['event_id']);
            if($m===null||$e===null)return self::error('invalid_request',400);
            $a=$service->acknowledge($user,$id,$m,$e);
            return $a['status']!=='ok'?self::failure($a['status']):self::data(['acknowledged'=>true]);
        }
        $a=$service->mutate($user,$post+['id'=>(string)$id,'operation'=>$action]);
        return $a['status']!=='ok'?self::failure($a['status']):self::data(['id'=>(string)$a['id']]);
    }
}
