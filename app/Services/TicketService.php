<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use PDO;
use PDOException;
use Throwable;
use ServiceDesk\Core\RequestId;

final readonly class TicketService
{
    public function __construct(private PDO $pdo, private ?AttachmentStore $attachments = null) {}

    private function withFiles(array $files, callable $fn): array
    {
        if (!$files) return $fn([],false,null);
        if ($this->attachments===null) return ['status'=>'invalid'];
        try { $this->attachments->validateBatch($files); }
        catch (\InvalidArgumentException) { return ['status'=>'invalid']; }
        $lock=$this->attachments->lock();
        if($lock===null) return ['status'=>'busy'];
        try {
            $probe=$fn($files,true,null);
            if($probe['status']!=='prepare')return $probe;
            $prepared=$this->attachments->prepare($files);
            $outcome=(object)['state'=>'unknown'];
            try {
                return $fn($prepared,false,$outcome);
            } finally {
                // Only dispose our own keys after a known transaction outcome.
                // A failed registry read or uncertain commit must retain the blobs.
                if (in_array($outcome->state,['not-started','rolled-back','committed'],true)) {
                    try {$this->attachments->discardUnused($this->pdo,$prepared);}
                    catch (Throwable) { error_log('ServiceDesk: staged attachment disposal failed; inspect orphan inventory.'); }
                }
            }
        } finally { fclose($lock); }
    }

    private function addAttachments(array $messages): array
    {
        if (!$messages) return $messages;
        $ids=array_map(static fn(array $m):int=>(int)$m['id'],$messages);
        $rows=$this->rows('SELECT id,message_id,original_name,mime_type,size_bytes FROM ticket_attachments WHERE message_id IN ('.implode(',',array_fill(0,count($ids),'?')).') ORDER BY id',$ids);
        $by=[];
        foreach($rows as $row){$mid=(int)$row['message_id'];unset($row['message_id']);$row['id']=(string)$row['id'];$by[$mid][]=$row;}
        foreach($messages as &$m) $m['attachments']=$by[(int)$m['id']]??[];
        unset($m);
        return $messages;
    }

    public function download(array $identity,int $id): array
    {
        if($this->attachments===null) return ['status'=>'missing'];
        $lock=$this->attachments->lock();
        if($lock===null) return ['status'=>'busy'];
        try {
            $result=$this->transaction(false,function()use($identity,$id):array {
                $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
                $row=$this->one('SELECT a.*,m.ticket_id FROM ticket_attachments a JOIN ticket_messages m ON m.id=a.message_id WHERE a.id=?',[$id]);
                if($row===null) return ['status'=>'missing'];
                $ticket=$this->one(self::SELECT.' WHERE t.id=?',[(int)$row['ticket_id']]);
                if($ticket===null||!$this->visible($actor,$ticket))return ['status'=>'missing'];
                return ['status'=>'ok','file'=>$row];
            });
            if($result['status']==='ok')$result['body']=$this->attachments->read($result['file']);
            return $result;
        }finally{fclose($lock);}
    }

    private function rows(string $sql, array $params = []): array
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    private function one(string $sql, array $params = []): ?array
    {
        return $this->rows($sql, $params)[0] ?? null;
    }

    private function execute(string $sql, array $params): int
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->rowCount();
    }

    private function transaction(bool $write, callable $fn, ?\stdClass $outcome=null): array
    {
        $started = false;
        $commitAttempted = false;
        $observedActive = false;
        if ($outcome !== null) $outcome->state='not-started';
        try {
            if ($this->pdo->exec($write ? 'BEGIN IMMEDIATE' : 'BEGIN')===false) throw new \RuntimeException('Cannot start ticket transaction');
            $started = true;
            if ($outcome !== null) $outcome->state='unknown';
            // Only rely on PDO's autocommit observation if this driver reports
            // the manually opened transaction as active in the first place.
            $observedActive = $this->pdo->inTransaction();
            $result = $fn();
            $commitAttempted = true;
            if ($this->pdo->exec('COMMIT')===false) throw new \RuntimeException('Cannot commit ticket transaction');
            if ($outcome !== null) $outcome->state='committed';
            return $result;
        } catch (Throwable $e) {
            $known = !$started;
            if ($started) {
                try { $known=$this->pdo->exec('ROLLBACK')!==false; }
                catch (Throwable) {
                    // SQLite FULL/IOERR may already have rolled back the whole
                    // transaction. Never infer rollback after attempting COMMIT.
                    if (!$commitAttempted) {
                        if ($observedActive) {
                            try { $known=!$this->pdo->inTransaction(); } catch (Throwable) {}
                        }
                        // Some PDO versions do not track SQL-issued BEGIN. An
                        // empty BEGIN/ROLLBACK on the same connection proves
                        // that the previous transaction ended without COMMIT.
                        if (!$known) {
                            try {
                                if ($this->pdo->exec('BEGIN')!==false) $known=$this->pdo->exec('ROLLBACK')!==false;
                            } catch (Throwable) {}
                        }
                    }
                }
                if ($known && $outcome !== null) $outcome->state='rolled-back';
                if (!$known) error_log('ServiceDesk: uncertain ticket transaction outcome; original exception retained.');
            }
            if ($known && $e instanceof PDOException && in_array(((int)($e->errorInfo[1] ?? 0)) & 255, [5,6], true)) return ['status'=>'busy'];
            throw $e;
        }
    }

    private function actor(array $identity): ?array
    {
        return $this->one('SELECT id, role, full_name, auth_version FROM users WHERE id=? AND auth_version=? AND is_active=1 AND must_change_password=0', [(int)($identity['id'] ?? 0),(int)($identity['auth_version'] ?? 0)]);
    }

    private function member(int $queue, int $user): bool
    {
        return $this->one('SELECT 1 FROM queue_operators WHERE queue_id=? AND user_id=?', [$queue,$user]) !== null;
    }

    private function visible(array $actor, array $ticket): bool
    {
        $id = (int)$actor['id'];
        if ($actor['role']==='admin' || (int)$ticket['author_id']===$id) return true;
        return $actor['role']==='operator' && $this->member((int)$ticket['queue_id'],$id)
            && ((int)$ticket['operator_id']===$id || ($ticket['status']==='new' && (int)$ticket['queue_active']===1));
    }

    private function permissions(array $actor, array $ticket): array
    {
        $id = (int)$actor['id'];
        $own = (int)$ticket['author_id']===$id;
        $admin = $actor['role']==='admin';
        $assigned = $actor['role']==='operator' && (int)$ticket['operator_id']===$id && $this->member((int)$ticket['queue_id'],$id);
        $open = $ticket['status']!=='closed';
        $active = (int)$ticket['queue_active']===1;
        return [
            'claim'=>$active && $ticket['status']==='new' && ($admin || (!$own && $actor['role']==='operator' && $this->member((int)$ticket['queue_id'],$id))),
            'assign'=>$open && $active && ($admin || $assigned),
            'return'=>$open && $ticket['operator_id']!==null && ($admin || $assigned),
            'transfer'=>$admin || ($open && $assigned),
            'waiting'=>$open && $ticket['status']==='in_progress' && ($admin || $assigned),
            'reply'=>$open && ($own || $admin || $assigned),
            'close'=>$open && ($own || $admin || $assigned),
            'reopen'=>!$open && $active && ($own || $admin || $assigned),
        ];
    }

    private const SELECT = 'SELECT t.id,t.author_id,t.queue_id,t.operator_id,t.subject,t.status,t.source,t.created_at,t.updated_at,t.first_response_at,t.first_closed_at,t.closed_at,t.revision,q.name AS queue_name,q.is_active AS queue_active,a.full_name AS author_name,o.full_name AS operator_name FROM tickets t JOIN queues q ON q.id=t.queue_id JOIN users a ON a.id=t.author_id LEFT JOIN users o ON o.id=t.operator_id';

    private function queues(): array { return $this->rows('SELECT id,name FROM queues WHERE is_active=1 ORDER BY sort_order,id'); }

    private function visibilityFilter(array $actor): array
    {
        $id=(int)$actor['id'];
        return match($actor['role']) {
            'user'=>['t.author_id=?',[$id]],
            'operator'=>["(t.author_id=? OR (EXISTS (SELECT 1 FROM queue_operators m WHERE m.queue_id=t.queue_id AND m.user_id=?) AND (t.operator_id=? OR (t.status='new' AND q.is_active=1))))",[$id,$id,$id]],
            'admin'=>['1=1',[]],
            default=>['1=0',[]],
        };
    }

    private const UNREAD = "(SELECT COUNT(*) FROM ticket_messages m WHERE m.ticket_id=t.id AND m.author_id<>? AND m.id>COALESCE((SELECT message_id FROM ticket_reads WHERE ticket_id=t.id AND user_id=?),0)) + (SELECT COUNT(*) FROM ticket_events e WHERE e.ticket_id=t.id AND e.actor_id<>? AND e.id>COALESCE((SELECT event_id FROM ticket_reads WHERE ticket_id=t.id AND user_id=?),0))";

    public function summary(array $identity): array
    {
        return $this->transaction(false,function()use($identity):array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $id=(int)$actor['id']; [$where,$args]=$this->visibilityFilter($actor);
            $row=$this->one("SELECT COUNT(*) AS all_count, COALESCE(SUM(t.author_id=? AND t.status<>'closed'),0) AS mine, COALESCE(SUM(t.operator_id=? AND t.status<>'closed'),0) AS assigned, COALESCE(SUM(t.status='new' AND q.is_active=1 AND t.author_id<>?),0) AS free, COALESCE(SUM((".self::UNREAD.")>0),0) AS unread FROM tickets t JOIN queues q ON q.id=t.queue_id WHERE ".$where, array_merge([$id,$id,$id,$id,$id,$id,$id],$args));
            if($actor['role']==='user') {unset($row['free'],$row['assigned']);}
            if($actor['role']==='admin') $row['free']=(int)$this->one("SELECT COUNT(*) AS n FROM tickets t JOIN queues q ON q.id=t.queue_id WHERE t.status='new' AND q.is_active=1")['n'];
            if($actor['role']==='operator') {
                $row['free']=(int)$this->one("SELECT COUNT(*) AS n FROM tickets t JOIN queues q ON q.id=t.queue_id WHERE t.status='new' AND q.is_active=1 AND t.author_id<>? AND EXISTS(SELECT 1 FROM queue_operators WHERE queue_id=t.queue_id AND user_id=?)",[$id,$id])['n'];
            }
            return ['status'=>'ok','counts'=>array_map('intval',$row)];
        });
    }

    public function creationOptions(array $identity): array
    {
        return $this->transaction(false,function()use($identity):array {
            $actor=$this->actor($identity);
            return $actor===null?['status'=>'forbidden']:['status'=>'ok','actor'=>$actor,'queues'=>$this->queues()];
        });
    }

    public function listing(array $identity, array $query): array
    {
        return $this->transaction(false,function () use($identity,$query): array {
            $actor=$this->actor($identity);
            if ($actor===null) return ['status'=>'forbidden'];
            $id=(int)$actor['id'];
            $scope=$query['scope'] ?? 'all';
            $status=$query['status'] ?? '';
            $queue=$query['queue'] ?? '';
            $search=$query['q'] ?? '';
            $page=AdminUserService::positiveInt($query['page'] ?? '1');
            if (!in_array($scope,['all','mine','free','assigned'],true) || !in_array($status,['','new','in_progress','waiting_user','closed'],true) || !is_string($search) || strlen($search)>800 || preg_match('//u',$search)!==1 || $page===null || ($queue!=='' && AdminUserService::positiveInt($queue)===null)) return ['status'=>'invalid'];
            if ($actor['role']==='user' && in_array($scope,['free','assigned'],true)) return ['status'=>'forbidden'];
            [$visibility,$args]=$this->visibilityFilter($actor); $where=[$visibility];
            $open=$query['open']??'';
            if(!in_array($open,['','1'],true)) return ['status'=>'invalid'];
            if($open==='1') $where[]="t.status<>'closed'";
            $unread=$query['unread']??'';
            if(!in_array($unread,['','1'],true)) return ['status'=>'invalid'];
            if($unread==='1') { $where[]='('.self::UNREAD.')>0'; array_push($args,$id,$id,$id,$id); }
            if ($scope==='mine') { $where[]='t.author_id=?'; $args[]=$id; }
            if ($scope==='free') { $where[]="t.status='new' AND q.is_active=1"; if($actor['role']==='operator') { $where[]='t.author_id<>? AND EXISTS(SELECT 1 FROM queue_operators m WHERE m.queue_id=t.queue_id AND m.user_id=?)'; array_push($args,$id,$id); } }
            if ($scope==='assigned') { $where[]='t.operator_id=?'; $args[]=$id; }
            if ($status!=='') { $where[]='t.status=?'; $args[]=$status; }
            if ($queue!=='') { $where[]='t.queue_id=?'; $args[]=(int)$queue; }
            $period=AdminReportService::period($query);
            $author=$query['author']??''; $assignee=$query['assignee']??'';
            if($period===null || ($author!=='' && AdminUserService::positiveInt($author)===null) || ($assignee!=='' && AdminUserService::positiveInt($assignee)===null)) return ['status'=>'invalid'];
            if($actor['role']!=='admin' && ($author!==''||$assignee!==''))return ['status'=>'forbidden'];
            if($period['start']!==null){$where[]='t.created_at>=?';$args[]=$period['start'];}
            if($period['end']!==null){$where[]='t.created_at<?';$args[]=$period['end'];}
            if($author!==''){$where[]='t.author_id=?';$args[]=(int)$author;}
            if($assignee!==''){$where[]='t.operator_id=?';$args[]=(int)$assignee;}
            $people=$actor['role']==='admin'?$this->rows('SELECT id,login,full_name,role FROM users ORDER BY full_name,login'):[];
            $search=trim($search);
            if ($search!=='') {
                if (preg_match('/\A#?[0-9]{1,18}\z/',$search)) { $where[]='(t.id=? OR instr(t.subject,?)>0)'; array_push($args,(int)ltrim($search,'#'),$search); }
                else { $where[]='instr(t.subject,?)>0'; $args[]=$search; }
            }
            $from=' FROM tickets t JOIN queues q ON q.id=t.queue_id';
            $clause=$where===[]?'':' WHERE '.implode(' AND ',$where);
            $total=(int)$this->one('SELECT count(*) AS n'.$from.$clause,$args)['n'];
            $pages=max(1,(int)ceil($total/25)); $page=min($page,$pages);
            $rows=$this->rows(self::SELECT.$clause.' ORDER BY t.updated_at DESC,t.id DESC LIMIT 25 OFFSET '.(($page-1)*25),$args);
            if($rows){
                $ids=array_map(static fn(array $r):int=>(int)$r['id'],$rows);
                $counts=$this->rows('SELECT t.id,'.self::UNREAD.' AS n FROM tickets t WHERE t.id IN ('.implode(',',array_fill(0,count($ids),'?')).')',array_merge([$id,$id,$id,$id],$ids));
                $by=array_column($counts,'n','id');
                foreach($rows as &$row)$row['unread']=(int)$by[$row['id']];
                unset($row);
            }
            $queues=$this->queues();
            return ['status'=>'ok']+compact('rows','actor','scope','page','pages','total','queues','search','queue','unread','open','period','author','assignee','people')+['filter_status'=>$status];
        });
    }

    private function historyPage(int $id,bool $messages,int $before): array
    {
        $table=$messages?'ticket_messages':'ticket_events';
        $where=$before>0?' AND id<?':'';
        $args=$before>0?[$id,$before]:[$id];
        $rows=$this->rows('SELECT * FROM '.$table.' WHERE ticket_id=?'.$where.' ORDER BY id DESC LIMIT 101',$args);
        $more=count($rows)>100;
        if($more)array_pop($rows);
        $rows=array_reverse($rows);
        $cursor=$more?(int)$rows[0]['id']:0;
        return [$messages?$this->addAttachments($rows):$rows,$cursor];
    }

    private function unreadGap(int $id,bool $messages,int $first,int $read,int $actor): int
    {
        if($first<1||$read>=$first)return 0;
        $table=$messages?'ticket_messages':'ticket_events';
        $author=$messages?'author_id':'actor_id';
        return (int)$this->one('SELECT COALESCE(MIN(id),0) AS n FROM '.$table.' WHERE ticket_id=? AND id>? AND id<? AND '.$author.'<>?',[$id,$read,$first,$actor])['n'];
    }

    public function detail(array $identity,int $id,int $beforeMessage=0,int $beforeEvent=0): array
    {
        return $this->transaction(false,function () use($identity,$id,$beforeMessage,$beforeEvent): array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $ticket=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            if($ticket===null || !$this->visible($actor,$ticket)) return ['status'=>'missing'];
            $actions=$this->permissions($actor,$ticket);
            // Client context belongs to the immutable creation event, independent of history pagination.
            $created=$this->one("SELECT new_values FROM ticket_events WHERE ticket_id=? AND type='created' ORDER BY id LIMIT 1",[$id]);
            $client_metadata=null;
            if($created!==null){
                $state=json_decode($created['new_values'],true,16,JSON_THROW_ON_ERROR);
                if(array_key_exists('client_metadata',$state)){
                    $client_metadata=is_array($state['client_metadata'])?TicketClientContext::normalize($state['client_metadata']):null;
                    if($client_metadata===null)throw new \RuntimeException('Invalid stored client context');
                }
            }
            [$messages,$message_before]=$this->historyPage($id,true,$beforeMessage);
            [$events,$event_before]=$this->historyPage($id,false,$beforeEvent);
            $historical=$beforeMessage>0||$beforeEvent>0;
            $read=$this->one('SELECT message_id,event_id FROM ticket_reads WHERE ticket_id=? AND user_id=?',[$id,(int)$actor['id']]);
            $read_message=(int)($read['message_id']??0);$read_event=(int)($read['event_id']??0);
            $message_gap=$historical?0:$this->unreadGap($id,true,(int)($messages[0]['id']??0),$read_message,(int)$actor['id']);
            $event_gap=$historical?0:$this->unreadGap($id,false,(int)($events[0]['id']??0),$read_event,(int)$actor['id']);
            $operators=[];
            if($actions['assign']){
                $sql="SELECT id,full_name,login FROM users u WHERE is_active=1 AND (role='admin' OR (role='operator' AND id<>? AND EXISTS(SELECT 1 FROM queue_operators m WHERE m.queue_id=? AND m.user_id=u.id)))";
                $args=[(int)$ticket['author_id'],(int)$ticket['queue_id']];
                if($actor['role']!=='admin'){$sql.=' AND EXISTS(SELECT 1 FROM queue_operators m WHERE m.queue_id=? AND m.user_id=u.id)';$args[]=(int)$ticket['queue_id'];}
                $operators=$this->rows($sql.' ORDER BY full_name,id',$args);
            }
            $queues=$actions['transfer'] ? $this->queues() : [];
            $state_key=$this->stateKey($ticket,$actions);
            return ['status'=>'ok']+compact('ticket','actions','messages','events','operators','queues','actor','state_key','historical','message_before','event_before','read_message','read_event','message_gap','event_gap','client_metadata');
        });
    }

    private function stateKey(array $ticket,array $actions): string
    {
        return hash('sha256',json_encode([$ticket['status'],$ticket['queue_id'],$ticket['queue_active'],$ticket['operator_id'],$actions],JSON_THROW_ON_ERROR));
    }

    public function conversation(array $identity,int $id,int $message,int $event,int $beforeMessage=0,int $beforeEvent=0): array
    {
        return $this->transaction(false,function()use($identity,$id,$message,$event,$beforeMessage,$beforeEvent):array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $ticket=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            if($ticket===null||!$this->visible($actor,$ticket)) return ['status'=>'missing'];
            $message_before=0;$event_before=0;
            if($beforeMessage||$beforeEvent){
                [$messages,$message_before]=$beforeMessage?$this->historyPage($id,true,$beforeMessage):[[],0];
                [$events,$event_before]=$beforeEvent?$this->historyPage($id,false,$beforeEvent):[[],0];
                // Older messages use the same public field set as normal polling.
                foreach($messages as &$row)unset($row['ticket_id']);unset($row);
                foreach($events as &$row)unset($row['ticket_id'],$row['actor_id'],$row['old_values'],$row['request_id']);unset($row);
            }else{
                $messages=$this->addAttachments($this->rows('SELECT id,author_id,author_name_snapshot,author_role_snapshot,body,created_at FROM ticket_messages WHERE ticket_id=? AND id>? ORDER BY id LIMIT 100',[$id,$message]));
                $events=$this->rows('SELECT id,actor_name_snapshot,type,new_values,comment,created_at FROM ticket_events WHERE ticket_id=? AND id>? ORDER BY id LIMIT 100',[$id,$event]);
            }
            $actions=$this->permissions($actor,$ticket);
            return ['status'=>'ok','revision'=>(int)$ticket['revision'],'ticket_status'=>$ticket['status'],'queue_name'=>$ticket['queue_name'].((int)$ticket['queue_active']===0?' (неактивна)':''),'operator_name'=>$ticket['operator_name']??'Не назначен','updated_at'=>(int)$ticket['updated_at'],'can_reply'=>$actions['reply'],'can_claim'=>$actions['claim'],'state_key'=>$this->stateKey($ticket,$actions),'messages'=>$messages,'events'=>$events,'message_before'=>(string)$message_before,'event_before'=>(string)$event_before];
        });
    }

    public function acknowledge(array $identity,int $id,int $message,int $event): array
    {
        return $this->transaction(true,function()use($identity,$id,$message,$event):array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $ticket=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            if($ticket===null||!$this->visible($actor,$ticket)) return ['status'=>'missing'];
            // Clamp each cursor to a real row in this ticket. No future cursor is stored.
            $m=(int)$this->one('SELECT COALESCE(MAX(id),0) AS n FROM ticket_messages WHERE ticket_id=? AND id<=?',[$id,$message])['n'];
            $e=(int)$this->one('SELECT COALESCE(MAX(id),0) AS n FROM ticket_events WHERE ticket_id=? AND id<=?',[$id,$event])['n'];
            $this->execute('INSERT INTO ticket_reads(ticket_id,user_id,message_id,event_id) VALUES(?,?,?,?) ON CONFLICT(ticket_id,user_id) DO UPDATE SET message_id=MAX(message_id,excluded.message_id),event_id=MAX(event_id,excluded.event_id)',[$id,(int)$actor['id'],$m,$e]);
            return ['status'=>'ok'];
        });
    }

    public function reply(array $identity,int $id,array $post,array $files=[]): array
    {
        $body=self::text($post['body']??null,10000,true);
        $key=$post['reply_key']??null; $mode=$post['mode']??'send';
        if($body===null||($body===''&&!$files)||!is_string($key)||!preg_match('/\A[a-f0-9]{64}\z/',$key)||!in_array($mode,['send','waiting'],true)) return ['status'=>'invalid'];
        $digest=hash('sha256',json_encode($files?[$body,$mode,AttachmentStore::signature($files)]:[$body,$mode],JSON_THROW_ON_ERROR));
        return $this->withFiles($files,fn(array $files,bool $probe,?\stdClass $outcome)=> $this->transaction(!$probe,function()use($identity,$id,$body,$key,$mode,$digest,$files,$probe):array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $ticket=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            if($ticket===null||!$this->visible($actor,$ticket)) return ['status'=>'missing'];
            $uid=(int)$actor['id'];
            $prior=$this->one('SELECT digest,message_id FROM ticket_reply_keys WHERE ticket_id=? AND user_id=? AND operation_key=?',[$id,$uid,$key]);
            if($prior!==null) return hash_equals($prior['digest'],$digest)?['status'=>'ok','message_id'=>(int)$prior['message_id']]:['status'=>'conflict'];
            $permissions=$this->permissions($actor,$ticket);
            if(!$permissions['reply']||($mode==='waiting'&&!$permissions['waiting'])) return ['status'=>'forbidden'];
            $now=time();
            if((int)$this->one('SELECT COUNT(*) AS n FROM ticket_messages WHERE author_id=? AND created_at>?',[$uid,$now-60])['n']>=30) return ['status'=>'rate'];
            if($files&&!$this->attachments->hasCapacity($this->pdo,$files,!$probe)) return ['status'=>'quota'];
            if($probe)return ['status'=>'prepare'];
            $own=(int)$ticket['author_id']===$uid;
            $status=$ticket['status']; $type=null;
            if($mode==='waiting') { $status='waiting_user'; $type='waiting'; }
            elseif($own && $status==='waiting_user') { $status='in_progress'; $type='response_received'; }
            $first=$ticket['first_response_at'];
            if(!$own && ($actor['role']==='admin'||$actor['role']==='operator')) $first??=$now;
            $this->execute('INSERT INTO ticket_messages(ticket_id,author_id,author_name_snapshot,author_role_snapshot,body,created_at) VALUES(?,?,?,?,?,?)',[$id,$uid,$actor['full_name'],$actor['role'],$body,$now]);
            $message=(int)$this->pdo->lastInsertId();
            if($files)$this->attachments->persist($this->pdo,$message,$files,$now);
            $this->execute('INSERT INTO ticket_reply_keys VALUES(?,?,?,?,?)',[$id,$uid,$key,$digest,$message]);
            if($this->execute('UPDATE tickets SET status=?,first_response_at=?,updated_at=?,revision=revision+1 WHERE id=? AND revision=?',[$status,$first,$now,$id,(int)$ticket['revision']])!==1) throw new \RuntimeException('Cannot update ticket after reply');
            if($type!==null) $this->event($actor,$id,$type,$this->snapshot($ticket),$this->snapshot($this->one(self::SELECT.' WHERE t.id=?',[$id])),$now);
            return ['status'=>'ok','message_id'=>$message];
        },$outcome));
    }

    public static function text(mixed $value,int $max,bool $multiline): ?string
    {
        if(!is_string($value)||strlen($value)>4*$max||preg_match('//u',$value)!==1) return null;
        $value=trim(str_replace(["\r\n","\r"],"\n",$value));
        if(preg_match($multiline?'/[\x00-\x08\x0B-\x1F\x7F-\x9F]/u':'/\p{Cc}/u',$value)!==0||mb_strlen($value,'UTF-8')>$max) return null;
        return $value;
    }

    private function event(array $actor,int $ticket,string $type,array $old,array $new,int $now,string $comment=''): void
    {
        // Store only historical labels and relevant state, never credentials or contact details.
        $this->execute('INSERT INTO ticket_events(ticket_id,actor_id,actor_name_snapshot,type,old_values,new_values,comment,created_at,request_id) VALUES(?,?,?,?,?,?,?,?,?)',[$ticket,(int)$actor['id'],$actor['full_name'],$type,json_encode($old,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE),json_encode($new,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE),$comment,$now,RequestId::current()]);
    }

    private function snapshot(array $ticket): array
    {
        return ['status'=>$ticket['status'],'queue_id'=>(int)$ticket['queue_id'],'queue_name'=>$ticket['queue_name'],'operator_id'=>$ticket['operator_id']===null?null:(int)$ticket['operator_id'],'operator_name'=>$ticket['operator_name']];
    }

    public function create(array $identity,array $post,array $files=[],?array $clientMetadata=null): array
    {
        $queue=AdminUserService::positiveInt($post['queue_id']??null);
        $subject=self::text($post['subject']??null,200,false);
        $body=self::text($post['body']??null,10000,true);
        $key=$post['create_key']??null;
        if($queue===null||$subject===null||$subject===''||$body===null||($body===''&&!$files)||!is_string($key)||!preg_match('/\A[a-f0-9]{64}\z/',$key)) return ['status'=>'invalid'];
        if($clientMetadata!==null){
            $clientMetadata=TicketClientContext::normalize($clientMetadata);
            if($clientMetadata===null)return ['status'=>'invalid'];
        }
        // Preserve the exact digest for legacy web creations and retries.
        $parts=$files?[$queue,$subject,$body,AttachmentStore::signature($files)]:[$queue,$subject,$body];
        if($clientMetadata!==null)$parts[]=['source'=>'api','metadata'=>(object)$clientMetadata];
        $digest=hash('sha256',json_encode($parts,JSON_THROW_ON_ERROR));
        return $this->withFiles($files,fn(array $files,bool $probe,?\stdClass $outcome)=> $this->transaction(!$probe,function()use($identity,$queue,$subject,$body,$key,$digest,$files,$probe,$clientMetadata):array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $id=(int)$actor['id'];
            $prior=$this->one('SELECT id,create_digest FROM tickets WHERE author_id=? AND create_key=?',[$id,$key]);
            if($prior!==null) return hash_equals($prior['create_digest'],$digest)?['status'=>'ok','id'=>(int)$prior['id']]:['status'=>'conflict'];
            if($this->one('SELECT 1 FROM queues WHERE id=? AND is_active=1',[$queue])===null) return ['status'=>'invalid_queue'];
            $now=time();
            if((int)$this->one('SELECT COUNT(*) AS n FROM tickets WHERE author_id=? AND created_at>?',[$id,$now-60])['n']>=30) return ['status'=>'rate'];
            if($files&&!$this->attachments->hasCapacity($this->pdo,$files,!$probe)) return ['status'=>'quota'];
            if($probe)return ['status'=>'prepare'];
            $this->execute('INSERT INTO tickets(author_id,queue_id,subject,created_at,updated_at,create_key,create_digest) VALUES(?,?,?,?,?,?,?)',[$id,$queue,$subject,$now,$now,$key,$digest]);
            $ticket=(int)$this->pdo->lastInsertId();
            $this->execute('INSERT INTO ticket_messages(ticket_id,author_id,author_name_snapshot,author_role_snapshot,body,created_at) VALUES(?,?,?,?,?,?)',[$ticket,$id,$actor['full_name'],$actor['role'],$body,$now]);
            if($files)$this->attachments->persist($this->pdo,(int)$this->pdo->lastInsertId(),$files,$now);
            $fresh=$this->one(self::SELECT.' WHERE t.id=?',[$ticket]);
            $state=$this->snapshot($fresh);
            if($clientMetadata!==null)$state['client_metadata']=(object)$clientMetadata;
            $this->event($actor,$ticket,'created',[],$state,$now);
            return ['status'=>'ok','id'=>$ticket];
        },$outcome));
    }

    public function mutate(array $identity,array $post,bool $knownClaim=false): array
    {
        $id=AdminUserService::positiveInt($post['id']??null);
        $revision=AdminUserService::positiveInt($post['revision']??null);
        $op=$post['operation']??null;
        if($id===null||$revision===null||!in_array($op,['claim','assign','return','transfer','waiting','close','reopen'],true)) return ['status'=>'invalid'];
        $comment=$op==='close'?self::text($post['comment']??'',10000,true):'';
        if($comment===null) return ['status'=>'invalid'];
        return $this->transaction(true,function()use($identity,$post,$id,$revision,$op,$comment,$knownClaim):array {
            $actor=$this->actor($identity); if($actor===null) return ['status'=>'forbidden'];
            $ticket=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            if($ticket===null) return ['status'=>'missing'];
            if(!$this->visible($actor,$ticket)) {
                // A proof of prior visibility is checked by the controller. No arbitrary ID oracle.
                if($op==='claim' && $knownClaim && $actor['role']==='operator' && $this->member((int)$ticket['queue_id'],(int)$actor['id'])) return ['status'=>'conflict'];
                return ['status'=>'missing'];
            }
            if((int)$ticket['revision']!==$revision) return ['status'=>'conflict'];
            if(!$this->permissions($actor,$ticket)[$op]) return ['status'=>'forbidden'];
            $queue=(int)$ticket['queue_id']; $operator=$ticket['operator_id']; $status=$ticket['status'];
            $type=match($op){'claim'=>'claimed','assign'=>'assigned','return'=>'returned','transfer'=>'transferred','waiting'=>'waiting','close'=>'closed','reopen'=>'reopened'};
            switch($op){
                case 'claim': $operator=(int)$actor['id']; $status='in_progress'; break;
                case 'assign':
                    $operator=AdminUserService::positiveInt($post['operator_id']??null);
                    if($operator===null||($actor['role']!=='admin' && !$this->member($queue,$operator))||$this->one("SELECT id FROM users u WHERE id=? AND is_active=1 AND (role='admin' OR (role='operator' AND id<>? AND EXISTS(SELECT 1 FROM queue_operators WHERE queue_id=? AND user_id=u.id)))",[$operator,(int)$ticket['author_id'],$queue])===null) return ['status'=>'invalid_operator'];
                    if($ticket['operator_id']!==null && (int)$ticket['operator_id']===$operator) return ['status'=>'conflict'];
                    $status='in_progress'; break;
                case 'return': case 'reopen': $operator=null; $status='new'; break;
                case 'transfer':
                    $target=AdminUserService::positiveInt($post['queue_id']??null);
                    if($target===null||$target===$queue||$this->one('SELECT 1 FROM queues WHERE id=? AND is_active=1',[$target])===null) return ['status'=>'invalid_queue'];
                    $queue=$target;
                    if($status!=='closed'){ $operator=null; $status='new'; }
                    break;
                case 'waiting': $status='waiting_user'; break;
                case 'close': $status='closed'; break;
            }
            $now=time();
            $closed=$status==='closed'?($ticket['closed_at']??$now):null;
            $first=$status==='closed'?($ticket['first_closed_at']??$now):$ticket['first_closed_at'];
            $guard=$op==='claim'?" AND status='new' AND operator_id IS NULL":'';
            if($this->execute('UPDATE tickets SET queue_id=?,operator_id=?,status=?,updated_at=?,closed_at=?,first_closed_at=?,revision=revision+1 WHERE id=? AND revision=?'.$guard,[$queue,$operator,$status,$now,$closed,$first,$id,$revision])!==1) return ['status'=>'conflict'];
            $fresh=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            $this->event($actor,$id,$type,$this->snapshot($ticket),$this->snapshot($fresh),$now,$comment);
            return ['status'=>'ok','id'=>$id,'visible'=>$this->visible($actor,$fresh)];
        });
    }

    // Called only inside the administrative writer transaction, before eligibility changes.
    public function releaseAssignmentsLocked(array $identity,int $user,?int $queue=null): array
    {
        $actor=$this->actor($identity);
        if($actor===null||$actor['role']!=='admin') throw new \RuntimeException('Unauthorized assignment release');
        $args=[$user]; $where=" WHERE t.operator_id=? AND t.status<>'closed'";
        if($queue!==null){$where.=' AND t.queue_id=?';$args[]=$queue;}
        $released=[];
        foreach($this->rows(self::SELECT.$where,$args) as $ticket){
            $id=(int)$ticket['id']; $now=time();
            if($this->execute("UPDATE tickets SET operator_id=NULL,status='new',updated_at=?,revision=revision+1 WHERE id=? AND revision=?",[$now,$id,(int)$ticket['revision']])!==1) throw new \RuntimeException('Cannot release assignment');
            $fresh=$this->one(self::SELECT.' WHERE t.id=?',[$id]);
            $this->event($actor,$id,'operator_removed',$this->snapshot($ticket),$this->snapshot($fresh),$now);
            $released[]=$id;
        }
        return $released;
    }
}
