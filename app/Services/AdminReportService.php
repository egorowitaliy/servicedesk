<?php
declare(strict_types=1);
namespace ServiceDesk\Services;

use PDO;
use DateTimeImmutable;
use Throwable;

/** Read-only reports; revalidate the session identity within a consistent snapshot. */
final readonly class AdminReportService
{
    public function __construct(private PDO $pdo, private array $config) {}
    private function rows(string $sql, array $args=[]): array {
        $s=$this->pdo->prepare($sql); $s->execute($args); return $s->fetchAll(PDO::FETCH_ASSOC);
    }
    private function scalar(string $sql,array $args=[]): mixed {
        $s=$this->pdo->prepare($sql); $s->execute($args); return $s->fetchColumn();
    }
    private function authorized(array $actor): bool {
        return (int)$this->scalar("SELECT count(*) FROM users WHERE id=? AND auth_version=? AND is_active=1 AND role='admin' AND must_change_password=0",[(int)($actor['id']??0),(int)($actor['auth_version']??0)])===1;
    }
    public const ACTIONS=['user.created','ad.user.provisioned','user.profile','user.role','user.activate','user.deactivate','user.reset','user.revoke','queue.created','queue.updated','invitation.created','invitation.revoked','invitation.lifetime','api.settings','maintenance.cleanup'];
    public static function period(array $query, bool $defaultMonth=false): ?array {
        $from=$query['from']??($defaultMonth?date('Y-m-01'):''); $to=$query['to']??($defaultMonth?date('Y-m-d'):'');
        $bounds=[];
        foreach([$from,$to] as $i=>$value){
            if(!is_string($value))return null;
            if($value===''){$bounds[]=null;continue;}
            if(!preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/',$value))return null;
            $d=DateTimeImmutable::createFromFormat('!Y-m-d',$value);
            if(!$d || $d->format('Y-m-d')!==$value || (int)$d->format('Y')<1970)return null;
            $bounds[]=($i===1?$d->modify('+1 day'):$d)->getTimestamp();
        }
        if($bounds[0]!==null && $bounds[1]!==null && $bounds[0]>=$bounds[1])return null;
        return ['from'=>$from,'to'=>$to,'start'=>$bounds[0],'end'=>$bounds[1]];
    }
    private static function condition(string $column,array $period,array &$args): string {
        $where=[];
        if($period['start']!==null){$where[]="$column >= ?";$args[]=$period['start'];}
        if($period['end']!==null){$where[]="$column < ?";$args[]=$period['end'];}
        return $where?implode(' AND ',$where):'1=1';
    }
    public function report(array $actor,string $kind,array $query): array {
        $this->pdo->exec('BEGIN');
        try {
            $data=$this->authorized($actor)?match($kind){'audit'=>$this->audit($query),'statistics'=>$this->statistics($query),'maintenance'=>$this->maintenance(),default=>['status'=>'invalid']}:['status'=>'forbidden'];
            $this->pdo->exec('COMMIT'); return $data;
        } catch(Throwable $e){$this->pdo->exec('ROLLBACK');throw $e;}
    }
    private function audit(array $query): array {
        $period=self::period($query); $page=AdminUserService::positiveInt($query['page']??'1');
        $action=$query['action']??''; $who=$query['actor']??'';
        if($period===null||$page===null||!is_string($action)||($action!==''&&!in_array($action,self::ACTIONS,true))||($who!==''&&AdminUserService::positiveInt($who)===null))return ['status'=>'invalid'];
        $args=[];$where=self::condition('a.created_at',$period,$args);
        if($action!==''){$where.=' AND a.action=?';$args[]=$action;}
        if($who!==''){$where.=' AND a.actor_id=?';$args[]=(int)$who;}
        $total=(int)$this->scalar('SELECT count(*) FROM audit_log a WHERE '.$where,$args);
        $pages=max(1,(int)ceil($total/25));$page=min($page,$pages);
        $events=$this->rows("SELECT a.*,COALESCE(au.directory_login,u.login) AS actor_login,tu.login AS target_internal_login,ta.directory_login AS target_directory_login,CASE a.target_type WHEN 'user' THEN COALESCE(ta.directory_login,tu.login) WHEN 'queue' THEN q.name ELSE NULL END AS target_name FROM audit_log a JOIN users u ON u.id=a.actor_id LEFT JOIN ad_identities au ON au.user_id=u.id LEFT JOIN users tu ON a.target_type='user' AND tu.id=a.target_id LEFT JOIN ad_identities ta ON ta.user_id=tu.id LEFT JOIN queues q ON a.target_type='queue' AND q.id=a.target_id WHERE ".$where.' ORDER BY a.created_at DESC,a.id DESC LIMIT 25 OFFSET '.(($page-1)*25),$args);
        foreach($events as &$event){
            $d=json_decode($event['safe_details'],true);
            if(is_array($d)&&is_string($d['target_name']??null)){
                // Older administrator events saved the synthetic local login. Resolve only
                // an exact identity-bound match; do not guess from the spelling of a name.
                if($event['target_type']==='user' && $event['target_directory_login']!==null && $d['target_name']===$event['target_internal_login']){
                    $event['historical_name']=false;
                }else{
                    $event['target_name']=$d['target_name'];$event['historical_name']=true;
                }
                // Provisioning recorded the real login at the time of the event.
                if($event['action']==='ad.user.provisioned' && $event['target_type']==='user' && (int)$event['actor_id']===(int)$event['target_id'] && $event['target_directory_login']!==null && ($event['historical_name']??false)){
                    $event['actor_login']=$event['target_name'];
                }
            }
            unset($event['target_internal_login'],$event['target_directory_login']);
            $event['operator_details']=[];
            foreach(['operators_added'=>'Добавлены','operators_removed'=>'Сняты'] as $key=>$label){
                foreach(is_array($d[$key]??null)?$d[$key]:[] as $id){if(!is_int($id))continue;$rows=$this->rows('SELECT COALESCE(a.directory_login,u.login) AS login,u.full_name FROM users u LEFT JOIN ad_identities a ON a.user_id=u.id WHERE u.id=?',[$id]);$event['operator_details'][]=$label.': '.($rows?($rows[0]['full_name'].' ('.$rows[0]['login'].')'):'Оператор').' · ID '.$id;}
            }
        } unset($event);
        $actors=$this->rows('SELECT DISTINCT u.id,COALESCE(d.directory_login,u.login) AS login FROM users u JOIN audit_log a ON a.actor_id=u.id LEFT JOIN ad_identities d ON d.user_id=u.id ORDER BY login,u.id');
        return ['status'=>'ok']+compact('period','page','pages','total','action','who','events','actors');
    }
    private function statistics(array $query): array {
        $period=self::period($query,true); if($period===null)return ['status'=>'invalid'];
        $args=[];$where=self::condition('created_at',$period,$args);
        $metrics=$this->rows('SELECT COUNT(*) AS created,COUNT(first_response_at) AS responded,AVG(first_response_at-created_at) AS response_seconds,COUNT(first_closed_at) AS first_closed,AVG(first_closed_at-created_at) AS close_seconds FROM tickets WHERE '.$where,$args)[0];
        $args=[];$where=self::condition('created_at',$period,$args);
        $metrics['closed']=(int)$this->scalar("SELECT COUNT(DISTINCT ticket_id) FROM ticket_events WHERE type='closed' AND ".$where,$args);
        $queues=$this->rows("SELECT q.id,q.name,q.is_active,COUNT(t.id) AS total,COALESCE(SUM(t.status='new'),0) AS new_count,COALESCE(SUM(t.status='in_progress'),0) AS in_progress,COALESCE(SUM(t.status='waiting_user'),0) AS waiting_user FROM queues q LEFT JOIN tickets t ON t.queue_id=q.id AND t.status<>'closed' GROUP BY q.id ORDER BY q.sort_order,q.id");
        $operators=$this->rows("SELECT u.id,COALESCE(a.directory_login,u.login) AS login,u.full_name,u.role,COUNT(t.id) AS total,COALESCE(SUM(t.status='in_progress'),0) AS in_progress,COALESCE(SUM(t.status='waiting_user'),0) AS waiting_user FROM users u LEFT JOIN ad_identities a ON a.user_id=u.id LEFT JOIN tickets t ON t.operator_id=u.id AND t.status<>'closed' WHERE u.is_active=1 AND u.role IN ('operator','admin') GROUP BY u.id ORDER BY login,u.id");
        return ['status'=>'ok']+compact('period','metrics','queues','operators');
    }
    private function maintenance(): array {
        $path=$this->config['database']['path'];if(!str_starts_with($path,'/'))$path=APP_ROOT.'/'.$path;
        $attachments=$this->rows('SELECT COUNT(*) AS count,COALESCE(SUM(size_bytes),0) AS bytes FROM ticket_attachments')[0];
        $storage=APP_ROOT.'/storage/attachments';
        $dbBytes=is_file($path)?filesize($path):false;
        $free=is_dir($storage)?disk_free_space($storage):false;
        // A separate sanitized root-published status, never access protected snapshots.
        $statusPath=APP_ROOT.'/config/backup-status.json';$backupStatus=null;
        if(is_file($statusPath)&&!is_link($statusPath)&&filesize($statusPath)<=4096){$s=json_decode((string)file_get_contents($statusPath),true);if(is_array($s)&&in_array($s['status']??null,['ok','error','running'],true)&&is_int($s['at']??null))$backupStatus=$s;}
        $pending=(int)$this->scalar('SELECT count(*) FROM file_deletion_jobs');
        return ['status'=>'ok','version'=>APP_VERSION,'php'=>PHP_VERSION,'sqlite'=>$this->scalar('SELECT sqlite_version()'),'db_bytes'=>$dbBytes,'free'=>$free,'attachments'=>$attachments,'quota'=>(int)$this->config['attachments']['quota_bytes'],'backup_status'=>$backupStatus,'pending_files'=>$pending];
    }
    /** Only known non-secret fields are rendered, never raw JSON. */
    public static function details(array $event): array {
        try {$d=json_decode($event['safe_details'],true,16,JSON_THROW_ON_ERROR);}catch(\JsonException){return ['Подробности недоступны'];}
        if(!is_array($d))return [];
        $out=[];$roles=['user'=>'Пользователь','operator'=>'Оператор','admin'=>'Администратор'];
        if (($event['action'] ?? null) === 'api.settings' && is_bool($d['new_enabled']??null) && is_int($d['new_ttl']??null)) {
            $out[]='API: '.($d['new_enabled']?'включён':'выключен');
            $out[]='TTL: '.$d['new_ttl'].' с';
            $out[]='Токены отозваны';
        }
        if (($event['action'] ?? null) === 'invitation.lifetime' && is_int($d['old_max_days'] ?? null) && is_int($d['new_max_days'] ?? null)) {
            $out[]='Максимальный срок (дней): '.$d['old_max_days'].' → '.$d['new_max_days'];
        }
        if(isset($d['old_role'],$d['new_role'])&&is_string($d['old_role'])&&is_string($d['new_role']))$out[]='Роль: '.($roles[$d['old_role']]??'—').' → '.($roles[$d['new_role']]??'—');
        elseif(isset($d['role'])&&is_string($d['role']))$out[]='Роль: '.($roles[$d['role']]??'—');
        if (($event['action'] ?? null) === 'user.profile' && is_array($d['changed_fields'] ?? null)) {
            $labels = ['full_name' => 'ФИО', 'department' => 'Подразделение', 'office' => 'Кабинет', 'phone' => 'Телефон', 'email' => 'Электронная почта'];
            $fields = [];
            foreach ($d['changed_fields'] as $field) {
                if (is_string($field) && isset($labels[$field])) $fields[] = $labels[$field];
            }
            if ($fields !== []) $out[] = 'Изменены поля: '.implode(', ', $fields);
        }
        if(isset($d['active']))$out[]='Состояние: '.($d['active']?'Активно':'Неактивно');
        if(($d['temporary_password']??false)===true)$out[]='Назначен временный пароль';
        if(($d['name_changed']??false)===true)$out[]='Название задано или изменено';
        if(($d['description_changed']??false)===true)$out[]='Описание задано или изменено';
        if(isset($d['sort_order'])&&is_int($d['sort_order']))$out[]='Порядок: '.$d['sort_order'];
        if(isset($d['expires_at'])&&is_int($d['expires_at']))$out[]='Действует до '.date('d.m.Y H:i',$d['expires_at']);
        if(isset($d['max_uses'])&&is_int($d['max_uses']))$out[]='Активаций: '.$d['max_uses'];
        foreach(['operators_added'=>'Добавлено операторов','operators_removed'=>'Снято операторов','queue_ids_removed'=>'Снято назначений очередей','tickets_released'=>'Возвращено заявок'] as $k=>$label){
            if(isset($d[$k])&&is_array($d[$k])&&$d[$k])$out[]=$label.': '.count(array_filter($d[$k],'is_int'));
        }
        if(($event['action']??null)==='maintenance.cleanup'){
            foreach(['tickets'=>'Удалено заявок','messages'=>'Сообщений','files'=>'Файлов'] as $k=>$label)if(is_int($d[$k]??null))$out[]=$label.': '.$d[$k];
            if(is_string($d['from']??null)&&is_string($d['to']??null))$out[]='Период: '.$d['from'].' — '.$d['to'];
            if(is_string($d['queue_name']??null))$out[]='Очередь: '.$d['queue_name'];
            if(is_int($d['bytes']??null))$out[]='Объём файлов: '.number_format($d['bytes']/1048576,2,',',' ').' МиБ';
        }
        return $out;
    }
}
