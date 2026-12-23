#!/usr/bin/env python3
"""Optional manual completion of the web setup; no package/service/vhost operations.
Never execute PHP produced by an unprivileged process. Reconstruct the fixed local config.
"""
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT=Path(__file__).resolve().parent.parent


def need(ok,msg):
    if not ok: raise RuntimeError(msg)


def secure_dir(path, uid=0, mode=None):
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==uid and not s.st_mode&0o022 and (mode is None or stat.S_IMODE(s.st_mode)==mode), 'Unsafe directory: '+str(path))
    return os.open(path, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)


def read_file(fd,name,uid,gid,mode,limit,sync=False):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    with os.fdopen(f,'rb') as stream:
        s=os.fstat(stream.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_gid==gid and stat.S_IMODE(s.st_mode)==mode and s.st_nlink==1 and s.st_size<=limit,'Unsafe file: '+name)
        data=stream.read(limit+1)
        need(len(data)==s.st_size and len(data)<=limit,'Unexpected file size: '+name)
        if sync: os.fsync(stream.fileno())
        return data


def parse_local(data,host):
    match=re.fullmatch(rb"<\?php\nreturn json_decode\(base64_decode\('([A-Za-z0-9+/=]+)',true\),true,512,JSON_THROW_ON_ERROR\);\n",data)
    need(match is not None,'Unexpected staged config syntax; never execute it')
    c=json.loads(base64.b64decode(match[1],validate=True))
    need(type(c) is dict and set(c)=={'title','organization','timezone','locale','allowed_hosts','require_https','attachments'},'Unexpected staged config fields')
    for key in ('title','organization'):
        v=c[key];need(type(v) is str and len(v)<=200 and (key!='title' or bool(v)) and not any(ord(ch)<32 or ord(ch)==127 for ch in v),'Invalid title/organization')
    need(type(c['timezone']) is str and re.fullmatch(r'[A-Za-z0-9_+/-]{1,100}',c['timezone']) is not None,'Invalid timezone')
    need(c['locale']=='ru' and c['allowed_hosts']==[host] and c['require_https'] is True,'Unexpected host/locale/TLS')
    a=c['attachments'];need(type(a) is dict and set(a)=={'enabled'} and type(a['enabled']) is bool,'Invalid attachment setting')
    payload=base64.b64encode(json.dumps(c,ensure_ascii=False,separators=(',',':')).encode()).decode()
    return ("<?php\nreturn json_decode(base64_decode('"+payload+"',true),true,512,JSON_THROW_ON_ERROR);\n").encode()


def clear_promotion(fd,name):
    # Reserved root-owned scratch name. Under the config directory lock only.
    temp='.setup-promote-'+name
    try: st=os.stat(temp,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError: return
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_gid in (0,33)
         and stat.S_IMODE(st.st_mode) in (0o600,0o640) and st.st_nlink in (1,2), 'Unsafe promotion scratch: '+name)
    if st.st_nlink==2:
        final=os.stat(name,dir_fd=fd,follow_symlinks=False)
        need((st.st_dev,st.st_ino)==(final.st_dev,final.st_ino), 'Unexpected promotion hardlink: '+name)
    os.unlink(temp,dir_fd=fd);os.fsync(fd)


def write_new(fd,name,data):
    temp='.setup-promote-'+name
    f=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(f,'wb') as stream:
            stream.write(data);stream.flush();os.fchown(stream.fileno(),0,33);os.fchmod(stream.fileno(),0o640);os.fsync(stream.fileno())
        # Atomic no-replace publication. The scratch alias is recoverable if
        # killed before unlink; the sealed final file is never overwritten.
        os.link(temp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
        os.fsync(fd)
    finally:
        clear_promotion(fd,name)


def main():
    need(os.geteuid()==0,'Run only as the server administrator (root); manual file-manager procedure is also documented')
    need(len(sys.argv)==1,'Run the helper from its own instance, without arguments')
    os.umask(0o077)
    # The privileged helper is trusted code, not an uploaded file from the PHP runtime.
    for path in (ROOT,ROOT/'bin',ROOT/'storage',ROOT/'config'):
        fd=secure_dir(path);os.close(fd)
    cfg=secure_dir(ROOT/'config');setup=None;pending=None;created=[];committed=False
    try:
        # Same lock order as HTTP: configuration directory, then staging directory.
        fcntl.flock(cfg,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(not os.path.lexists(ROOT/'config/maintenance.flag'),'Maintenance flag exists; finish maintenance separately')
        token=read_file(cfg,'setup.token',0,33,0o640,320)
        match=re.fullmatch(rb'([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\r?\n[a-f0-9]{64}\r?\n?',token)
        need(match is not None,'Invalid setup token file')
        # CLI dependencies may differ from FPM. Refuse before promotion; preflight emits only fixed diagnostics.
        preflight=subprocess.run(['runuser','-u','www-data','--','php','-d','opcache.enable_cli=0','-d','display_errors=0',str(ROOT/'bin/instance-check.php'),'preflight'],capture_output=True,text=True,timeout=60)
        need(preflight.returncode==0,'PHP CLI preflight failed: '+preflight.stderr.strip())
        setup=secure_dir(ROOT/'storage/setup',33,0o700);fcntl.flock(setup,fcntl.LOCK_EX|fcntl.LOCK_NB)
        pending=os.open('pending',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=setup)
        s=os.fstat(pending);need(s.st_uid==33 and s.st_gid==33 and stat.S_IMODE(s.st_mode)==0o700,'Unsafe pending directory')
        need(set(os.listdir(pending))=={'local.php','totp.key','ready'},'Unexpected staging entries; no cleanup attempted')
        need(read_file(pending,'ready',33,33,0o600,8)==b'ready\n','Installation is not ready')
        local=parse_local(read_file(pending,'local.php',33,33,0o600,8192),match[1].decode())
        key=read_file(pending,'totp.key',33,33,0o600,32);need(len(key)==32,'Invalid staged key length')
        db=ROOT/'storage/database/servicedesk.sqlite';s=db.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_uid==33 and s.st_gid==33 and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'Unsafe database file')
        # Reconfirm durable DB and staged entries before promoting configuration.
        dbfd=os.open(db,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            actual=os.fstat(dbfd)
            need((actual.st_dev,actual.st_ino)==(s.st_dev,s.st_ino) and stat.S_ISREG(actual.st_mode) and actual.st_uid==33 and actual.st_gid==33 and stat.S_IMODE(actual.st_mode)==0o600 and actual.st_nlink==1,'Database changed before sync')
            os.fsync(dbfd)
        finally: os.close(dbfd)
        dbdir=secure_dir(db.parent,33,0o700)
        try: os.fsync(dbdir)
        finally: os.close(dbdir)
        os.fsync(pending);os.fsync(setup)
        # Resume only a sealed, byte-identical partial promotion with the original token.
        for name,data in (('local.php',local),('totp.key',key)):
            clear_promotion(cfg,name)
            if os.path.lexists(ROOT/'config'/name):
                need(read_file(cfg,name,0,33,0o640,len(data),sync=True)==data,'Existing configuration differs; refusing to overwrite: '+name)
            else:
                write_new(cfg,name,data);created.append(name)
        os.fsync(cfg)
        # Only the freshly reconstructed configuration is loaded, by the unprivileged service account.
        result=subprocess.run(['runuser','-u','www-data','--','php','-d','opcache.enable_cli=0','-d','display_errors=0',str(ROOT/'bin/instance-check.php'),'check'],capture_output=True,text=True,timeout=60)
        need(result.returncode==0,'Instance check failed; staged files retained, no application access granted')
        os.unlink('setup.token',dir_fd=cfg);committed=True;os.fsync(cfg)
        print(result.stdout.strip())
        # Remove only our known, private staging entries; do not recursively delete data.
        try:
            for name in ('local.php','totp.key','ready'):os.unlink(name,dir_fd=pending)
            os.fsync(pending)
            if os.stat('pending',dir_fd=setup,follow_symlinks=False).st_ino==os.fstat(pending).st_ino:os.rmdir('pending',dir_fd=setup)
            os.fsync(setup)
        except OSError:print('WARNING: installation sealed; inspect residual private staging files manually')
        print('PASS: web installation sealed. Open /login. No services modified.')
    except BaseException:
        if not committed:
            for name in reversed(created):os.unlink(name,dir_fd=cfg)
            os.fsync(cfg)
        raise
    finally:
        for fd in (pending,setup,cfg):
            if fd is not None:os.close(fd)


if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:print('ERROR:',str(e),file=sys.stderr);sys.exit(1)
