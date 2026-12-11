<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;
use ServiceDesk\Services\AdminUserService;
use ServiceDesk\Services\TicketService;

final readonly class TicketController extends Controller
{
    private function ticketError(string $status): Response
    {
        return match ($status) {
            'missing' => $this->context->view->error(404),
            'forbidden' => $this->context->view->error(403),
            'busy' => $this->context->view->page($this->context->view->translate('ticket.title'), $this->context->view->translate('ticket.busy'), 429)->withHeader('Retry-After','1'),
            'rate' => $this->context->view->page($this->context->view->translate('ticket.title'), 'Слишком много операций. Повторите через минуту.', 429)->withHeader('Retry-After','60'),
            'conflict' => $this->context->view->render($this->context->view->translate('ticket.title'),'ticket-error',['message'=>'ticket.conflict'],409),
            default => $this->context->view->render($this->context->view->translate('ticket.title'),'ticket-error',['message'=>'ticket.'.$status],422),
        };
    }

    private function uploadBudget(array $actor, array $uploads): string
    {
        return (new \ServiceDesk\Security\UploadBudget(APP_ROOT.'/storage/cache/login-locks'))->consume((int)$actor['id'],$uploads,$this->context->uploadBudgetBytes);
    }

    public function tickets(Request $request, array $query = [], ?array $post = null, array $uploads=[]): Response
    {
        $actor = $this->currentUser($request, $post === null);
        if ($actor === null) return $this->redirect('/login');
        if ($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        if ($post !== null) {
            if (!$this->context->csrf->valid($post['_csrf'] ?? null)) return $this->context->view->error(403);
            $this->context->session->touch();
            $budget=$this->uploadBudget($actor,$uploads);
            if ($budget!=='ok') return $this->ticketError($budget);
            try { $files=$this->context->attachments->uploads($uploads,$post['upload_count']??null); $result=$this->context->tickets->create($actor,$post,$files); }
            catch (\InvalidArgumentException) { $result=['status'=>'attachment_invalid']; }
            if ($result['status']==='ok') return $this->redirect('/tickets/view?id='.$result['id']);
            if (!in_array($result['status'],['invalid','invalid_queue','attachment_invalid','quota'],true)) return $this->ticketError($result['status']);
            // Return entered text on validation errors. It is escaped in the template.
            $listing=$this->context->tickets->creationOptions($actor);
            if($listing['status']!=='ok') return $this->ticketError($listing['status']);
            $subject=TicketService::text($post['subject']??null,200,false)??'';
            $body=TicketService::text($post['body']??null,10000,true)??'';
            $queueId=AdminUserService::positiveInt($post['queue_id']??null);
            return $this->context->view->render($this->context->view->translate('ticket.create'),'ticket-new',$listing+['csrf'=>$this->context->csrf->token(),'create_key'=>bin2hex(random_bytes(32)),'error'=>'ticket.'.$result['status'],'subject'=>$subject,'body'=>$body,'queue_id'=>$queueId,'attachments'=>$this->context->attachments->uploadOptions()],422);
        }
        $listing=$this->context->tickets->listing($actor,$query);
        if($listing['status']!=='ok') return $this->ticketError($listing['status']);
        return $this->context->view->render($this->context->view->translate('ticket.title'),'tickets',$listing);
    }

    public function newTicket(Request $request): Response
    {
        $actor=$this->currentUser($request,true);
        if($actor===null) return $this->redirect('/login');
        if($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        $listing=$this->context->tickets->creationOptions($actor);
        if($listing['status']!=='ok') return $this->ticketError($listing['status']);
        return $this->context->view->render($this->context->view->translate('ticket.create'),'ticket-new',$listing+['csrf'=>$this->context->csrf->token(),'create_key'=>bin2hex(random_bytes(32)),'error'=>'','subject'=>'','body'=>'','queue_id'=>null,'attachments'=>$this->context->attachments->uploadOptions()]);
    }

    private function claimProof(int $id,int $revision): string
    {
        // Unlike the public CSRF token, this signing key never leaves the server.
        if (!is_string($_SESSION['_sd_ticket_claim_key'] ?? null)) {
            $_SESSION['_sd_ticket_claim_key'] = bin2hex(random_bytes(32));
        }
        return hash_hmac('sha256','ticket-claim:'.$id.':'.$revision,$_SESSION['_sd_ticket_claim_key']);
    }

    public function ticket(Request $request,array $query=[],?array $post=null): Response
    {
        $actor=$this->currentUser($request,$post===null);
        if($actor===null) return $this->redirect('/login');
        if($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        $id=AdminUserService::positiveInt($post===null?($query['id']??null):($post['id']??null));
        if($id===null) return $this->context->view->error(400);
        if($post!==null){
            if(!$this->context->csrf->valid($post['_csrf']??null)) return $this->context->view->error(403);
            $known=false;
            if(($post['operation']??null)==='claim'){
                $rev=AdminUserService::positiveInt($post['revision']??null);
                $proof=$post['claim_proof']??null;
                $known=$rev!==null && is_string($proof) && hash_equals($this->claimProof($id,$rev),$proof);
                if(!$known) return $this->context->view->error(403);
            }
            $this->context->session->touch();
            $result=$this->context->tickets->mutate($actor,$post,$known);
            if($result['status']!=='ok') return $this->ticketError($result['status']);
            return $this->redirect($result['visible']?'/tickets/view?id='.$id:'/tickets');
        }
        $beforeMessage=self::cursor($query['before_message']??'0');$beforeEvent=self::cursor($query['before_event']??'0');
        if($beforeMessage===null||$beforeEvent===null)return $this->context->view->error(400);
        $detail=$this->context->tickets->detail($actor,$id,$beforeMessage,$beforeEvent);
        if($detail['status']!=='ok') return $this->ticketError($detail['status']);
        return $this->context->view->render($this->context->view->translate('ticket.title').' #'.sprintf('%06d',$id),'ticket',$detail+['csrf'=>$this->context->csrf->token(),'claim_proof'=>$detail['actions']['claim']?$this->claimProof($id,(int)$detail['ticket']['revision']):'', 'reply_key'=>bin2hex(random_bytes(32)),'attachments'=>$this->context->attachments->uploadOptions()]);
    }

    private function jsonTicket(array $result): Response
    {
        $code=match($result['status']) {'ok'=>200,'missing'=>404,'forbidden'=>403,'invalid','attachment_invalid','quota'=>422,'conflict'=>409,'busy','rate'=>429,default=>500};
        $response=Response::json($result,$code);
        if($result['status']==='busy'||$result['status']==='rate') $response=$response->withHeader('Retry-After',$result['status']==='busy'?'1':'60');
        return $response;
    }

    private static function cursor(mixed $v): ?int
    {
        return $v==='0'||$v===0 ? 0 : AdminUserService::positiveInt($v);
    }

    public function ticketSummary(Request $request): Response
    {
        $actor=$this->currentUser($request,false);
        if($actor===null) return Response::json(['status'=>'unauthenticated'],401);
        if($this->passwordRequired($actor)) return Response::json(['status'=>'forbidden'],403);
        $this->context->session->close();
        return $this->jsonTicket($this->context->tickets->summary($actor));
    }

    public function conversation(Request $request,array $query,?array $post=null,bool $reply=false,array $uploads=[]): Response
    {
        $actor=$this->currentUser($request,false);
        if($actor===null) return Response::json(['status'=>'unauthenticated'],401);
        if($this->passwordRequired($actor)) return Response::json(['status'=>'forbidden'],403);
        $input=$post??$query;
        $id=AdminUserService::positiveInt($input['id']??null);
        if($id===null) return Response::json(['status'=>'invalid'],400);
        if($post!==null && !$this->context->csrf->valid($post['_csrf']??null)) return Response::json(['status'=>'forbidden'],403);
        if($reply){
            if($post===null) return Response::json(['status'=>'invalid'],405);
            $this->context->session->touch();
            $this->context->session->close();
            $budget=$this->uploadBudget($actor,$uploads);
            if ($budget!=='ok') return ($post['ajax']??null)==='1' ? $this->jsonTicket(['status'=>$budget]) : $this->ticketError($budget);
            try { $files=$this->context->attachments->uploads($uploads,$post['upload_count']??null); $result=$this->context->tickets->reply($actor,$id,$post,$files); }
            catch (\InvalidArgumentException) { $result=['status'=>'attachment_invalid']; }
            if(($post['ajax']??null)!=='1') return $result['status']==='ok'?$this->redirect('/tickets/view?id='.$id):$this->ticketError($result['status']);
            return $this->jsonTicket($result);
        }
        $message=self::cursor($input['message']??'0'); $event=self::cursor($input['event']??'0');
        if($message===null||$event===null) return Response::json(['status'=>'invalid'],400);
        if($post!==null) { $this->context->session->close(); return $this->jsonTicket($this->context->tickets->acknowledge($actor,$id,$message,$event)); }
        $beforeMessage=self::cursor($query['before_message']??'0');$beforeEvent=self::cursor($query['before_event']??'0');
        if($beforeMessage===null||$beforeEvent===null||(($beforeMessage||$beforeEvent)&&($message||$event)))return Response::json(['status'=>'invalid'],400);
        $result=$this->context->tickets->conversation($actor,$id,$message,$event,$beforeMessage,$beforeEvent);
        if($result['status']==='ok'){
            $result['status_label']=$this->context->view->translate('ticket.status.'.$result['ticket_status']);
            $result['updated_label']=date('d.m.Y H:i:s',$result['updated_at']);
            $result['claim_proof']=$result['can_claim']?$this->claimProof($id,$result['revision']):'';
            foreach($result['messages'] as &$row){$row['id']=(string)$row['id'];$row['author_id']=(string)$row['author_id'];$row['date']=date('d.m.Y H:i:s',(int)$row['created_at']);$row['role_label']=$this->context->view->translate('role.'.$row['author_role_snapshot']);} unset($row);
            foreach($result['events'] as &$row){
                $row['id']=(string)$row['id']; $row['date']=date('d.m.Y H:i:s',(int)$row['created_at']); $row['label']=$this->context->view->translate('ticket.event.'.$row['type']);
                $state=json_decode($row['new_values'],true,16,JSON_THROW_ON_ERROR);
                $row['state_label']=$this->context->view->translate('ticket.status.'.$state['status']).' · '.$state['queue_name'].($state['operator_name']!==null?' · '.$state['operator_name']:'');
                unset($row['new_values']);
            } unset($row);
        }
        $this->context->session->close();
        return $this->jsonTicket($result);
    }

    public function downloadAttachment(Request $request,array $query): Response
    {
        $actor=$this->currentUser($request,true);
        if($actor===null) return $this->redirect('/login');
        if($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        $id=AdminUserService::positiveInt($query['id']??null);
        if($id===null)return $this->context->view->error(400);
        $this->context->session->close();
        $result=$this->context->tickets->download($actor,$id);
        if($result['status']!=='ok')return $this->ticketError($result['status']);
        $file=$result['file'];
        return new Response(200,$result['body'],[
            'Content-Type'=>$file['mime_type'], 'Content-Length'=>(string)$file['size_bytes'],
            'Content-Disposition'=>"attachment; filename=download.".match($file['mime_type']){'image/jpeg'=>'jpg','image/png'=>'png','application/pdf'=>'pdf'}.
                "; filename*=UTF-8''".rawurlencode($file['original_name']),
            'Cache-Control'=>'private, no-store', 'X-Content-Type-Options'=>'nosniff',
        ]);
    }
}
