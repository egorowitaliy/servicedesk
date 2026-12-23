<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;

final readonly class OperationsController extends Controller
{
    public function adminApi(Request $request, ?array $post=null): Response
    {
        $actor=$this->currentUser($request,$post===null);
        if($actor===null)return $this->redirect('/login');
        if($this->passwordRequired($actor))return $this->redirect('/profile/password');
        if($actor['role']!=='admin')return $this->context->view->error(403);
        $error='';$status=200;
        if($post!==null){
            if(!$this->context->csrf->valid($post['_csrf']??null))return $this->context->view->error(403);
            if(!is_string($post['admin_password']??null))return $this->context->view->error(400);
            $this->context->session->touch();
            $reauth=$this->context->reauth->verify($actor,$post['admin_password'],$request->ip);
            if($reauth['status']==='expired'){$this->context->session->logout();return $this->redirect('/login');}
            if($reauth['status']==='blocked'||$reauth['status']==='busy')return $this->context->view->error(429)->withHeader('Retry-After',(string)max(1,($reauth['blocked_until']??time()+1)-time()));
            if($reauth['status']!=='ok'||$reauth['user_id']!==(int)$actor['id']||$reauth['auth_version']!==(int)$actor['auth_version']){$error='Неверный пароль администратора.';$status=422;}
            else {
                $result=$this->context->apiSettings->update($actor,$post,$this->context->apiCeiling['enabled']);
                if($result==='forbidden')return $this->context->view->error(403);
                if($result==='ok')return $this->redirect('/admin/api');
                $error=$result==='conflict'?'Настройки уже изменились. Проверьте новое значение.':'Проверьте параметры и разрешение в конфигурации сервера.';
                $status=$result==='conflict'?409:422;
            }
        }
        return $this->context->view->render('REST API','admin-api',[
            'control'=>$this->context->apiSettings->read(),'ceiling'=>$this->context->apiCeiling,
            'csrf'=>$this->context->csrf->token(),'max_bytes'=>$this->context->passwordMaxBytes,'error'=>$error,
        ],$status);
    }

    public function adminReport(Request $request, string $kind, array $query=[]): Response
    {
        $actor=$this->currentUser($request,true);
        if($actor===null)return $this->redirect('/login');
        if($this->passwordRequired($actor))return $this->redirect('/profile/password');
        if($actor['role']!=='admin')return $this->context->view->error(403);
        $data=$this->context->reports->report($actor,$kind,$query);
        if($data['status']!=='ok')return $this->context->view->error($data['status']==='forbidden'?403:400);
        $title=match($kind){'audit'=>'Журнал действий','statistics'=>'Статистика','maintenance'=>'Обслуживание'};
        return $this->context->view->render($title,'admin-report',$data+['kind'=>$kind,'cleanup_flash'=>$kind==='maintenance'?$this->takeCleanupResult($actor):null]);
    }

    private function takeCleanupResult(array $actor): ?array
    {
        $flash=$_SESSION['_sd_cleanup_result']??null;unset($_SESSION['_sd_cleanup_result']);
        return is_array($flash)&&($flash['version']??null)===(int)$actor['auth_version'] ? $flash : null;
    }

    public function adminCleanup(Request $request, array $query=[], ?array $post=null): Response
    {
        $actor=$this->currentUser($request,$post===null);
        if($actor===null)return $this->redirect('/login');
        if($this->passwordRequired($actor))return $this->redirect('/profile/password');
        if($actor['role']!=='admin')return $this->context->view->error(403);
        $error=''; $status=200; $result=null;
        if($post!==null){
            if(!$this->context->csrf->valid($post['_csrf']??null))return $this->context->view->error(403);
            if(($post['confirm']??null)!=='yes'||!is_string($post['admin_password']??null))return $this->context->view->error(400);
            $this->context->session->touch();
            $reauth=$this->context->reauth->verify($actor,$post['admin_password'],$request->ip);
            if($reauth['status']==='expired'){$this->context->session->logout();return $this->redirect('/login');}
            if($reauth['status']==='blocked'||$reauth['status']==='busy')return $this->context->view->error(429)->withHeader('Retry-After',(string)max(1,($reauth['blocked_until']??time()+1)-time()));
            if($reauth['status']!=='ok'||$reauth['user_id']!==(int)$actor['id']||$reauth['auth_version']!==(int)$actor['auth_version']){$error='Неверный пароль администратора.';$status=422;}
            else {
                $result=$this->context->cleanup->purge($actor,$post);
                if($result['status']==='forbidden')return $this->context->view->error(403);
                if($result['status']==='ok'){
                    $_SESSION['_sd_cleanup_result']=['version'=>(int)$actor['auth_version'],'tickets'=>$result['tickets'],'files'=>$result['files'],'pending'=>$result['pending']];
                    if (($post['_dialog']??null)==='1') return $this->redirect('/admin/maintenance');
                    return $this->redirect('/admin/cleanup?'.http_build_query(['from'=>$post['from'],'to'=>$post['to'],'queue'=>$post['queue']??'']));
                }
                $error='Очистка не выполнена: выборка изменилась или хранилище занято. Проверьте новый расчёт.';$status=409;
            }
            $query=$post;
        }
        $flash=$this->takeCleanupResult($actor);
        $preview=null;
        if(isset($query['from'])||isset($query['to'])){$preview=$this->context->cleanup->preview($actor,$query);if($preview['status']==='forbidden')return $this->context->view->error(403);}
        $stats=$this->context->reports->report($actor,'statistics',[]);
        if($stats['status']!=='ok')return $this->context->view->error(403);
        return $this->context->view->render('Очистка закрытых заявок','admin-cleanup',['preview'=>$preview,'query'=>$query,'queues'=>$stats['queues'],'csrf'=>$this->context->csrf->token(),'error'=>$error,'flash'=>$flash],$status);
    }
}
