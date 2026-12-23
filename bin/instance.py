#!/usr/bin/env python3
"""Provision/restore a separate ServiceDesk instance. No OS services are modified."""
import argparse
import fcntl
import getpass
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
import backup

SOURCE = Path(__file__).resolve().parent.parent
UID = GID = 33
CODE_DIRS = ('app', 'bin', 'database', 'deploy', 'docs', 'public', 'resources')
CODE_FILES = ('.gitignore', 'VERSION', 'LICENSE', 'README.md', 'CHANGELOG.md', 'config/defaults.php', 'config/local.example.php')
RUNTIME = ('database','attachments','logs','sessions','tmp','cache','cache/login-locks','cache/two-factor-locks','branding')
PRIVATE = ('backups','logs-fpm')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def php(script, *args, root=SOURCE, input=None):
    command = ['runuser','-u',pwd.getpwuid(UID).pw_name,'-g',grp.getgrgid(GID).gr_name,'--',
               'php','-d','opcache.enable_cli=0','-d','display_errors=0','-d','log_errors=0',
               str(root/'bin'/script),*args]
    result = subprocess.run(command, input=input, text=True, timeout=180, capture_output=True)
    if result.returncode:
        # Only the preflight's controlled diagnostics are safe to show.
        if script == 'instance-check.php' and args in (('preflight',),('config',),('check',)):
            print(result.stderr, file=sys.stderr, end='')
        raise RuntimeError(f'PHP command failed: {script}; no secret-bearing output printed')
    print(result.stdout.strip(),flush=True)


def trusted_file(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022,
            'Expected root-owned regular file without group/other write: '+str(path))


def protect(path, mode, uid=0, gid=0):
    os.chown(path, uid, gid)
    path.chmod(mode)


def copy_code(stage):
    for name in CODE_DIRS:
        src = SOURCE/name
        require(src.is_dir() and not src.is_symlink(),'Missing source directory: '+name)
        for p in src.rglob('*'):
            if any(part in ('__pycache__','local','development') for part in p.relative_to(src).parts):
                continue
            require(not p.is_symlink() and (p.is_dir() or p.is_file()), 'Unexpected source entry: '+str(p))
        shutil.copytree(src,stage/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc','local','development','audit-load.php','test-candidate.php','AUDIT.md','RC-CANDIDATE.md','PACKAGING.md'))
    for name in CODE_FILES:
        src=SOURCE/name
        require(src.is_file() and not src.is_symlink(),'Missing source file: '+name)
        dest=stage/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dest)
    protect(stage,0o755)
    for p in stage.rglob('*'):
        public=p==stage/'public' or stage/'public' in p.parents
        protect(p,(0o755 if public else 0o750) if p.is_dir() else (0o644 if public else 0o640),0,33)
    (stage/'storage').mkdir();protect(stage/'storage',0o750,0,33)
    for name in RUNTIME:
        path=stage/'storage'/name;path.mkdir();protect(path,0o700,33,33)
    for name in PRIVATE:
        path=stage/'storage'/name;path.mkdir();protect(path,0o700)
    protect(stage/'config',0o750,0,33)


def verify_payload(stage, *, allow_history=False, allow_upgrade_prefix=False):
    expected=backup.attachment_rows(stage/'storage/database/servicedesk.sqlite')
    actual={p.name:backup.file_record(p) for p in (stage/'storage/attachments').iterdir()}
    require(expected==actual,'Restored file list/hash differs from database')
    for p in (stage/'storage/attachments').iterdir():
        st=p.stat();require(st.st_uid==33 and st.st_gid==33 and stat.S_IMODE(st.st_mode)==0o600,'Unsafe restored attachment mode')
    backup.check_db(stage/'storage/database/servicedesk.sqlite',stage/'database/migrations',
                    allow_history=allow_history,allow_upgrade_prefix=allow_upgrade_prefix,require_admin=True)


def version_key(version):
    match = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-(dev|rc)([1-9]\d*))?',version)
    require(match is not None, 'Invalid snapshot version')
    major, minor, patch, phase, number = match.groups()
    return (int(major),int(minor),int(patch),{'dev':0,'rc':1,None:2}[phase],int(number or 0))


def provision(a):
    target=Path(a.target).absolute()
    parent=target.parent.resolve(strict=True)
    require(target.parent==parent and target.name not in ('.','..'),'Use a canonical target path without symlinks')
    require(parent.stat().st_uid==0 and not parent.stat().st_mode & 0o022,'Target parent must be root-owned and non-writable to group/others')
    require(not target.exists() and not target.is_symlink(),'Target already exists; refusing to overwrite')
    require(target!=SOURCE and SOURCE not in target.parents,'Target cannot be inside source tree')
    # Preflight uses the staged copy: unpacked release may be under /root.
    minimum=64*1024*1024
    snap=None
    upgrade=False
    if a.action=='restore':
        snap=Path(a.snapshot).resolve(strict=True)
        require(snap==Path(a.snapshot).absolute(),'Use canonical snapshot path')
        backup.verify_manifest(snap)
        version=(snap/'VERSION').read_text().strip()
        current=(SOURCE/'VERSION').read_text().strip()
        old_key, current_key = version_key(version), version_key(current)
        require(version==current or (a.allow_upgrade and old_key < current_key), 'Snapshot version differs; explicit --allow-upgrade required for older version')
        upgrade = version != current and a.allow_upgrade
        backup.check_db(snap/'database.sqlite',SOURCE/'database/migrations',allow_history=upgrade,
                        allow_upgrade_prefix=upgrade,require_admin=True)
        minimum+=2*sum(p.stat().st_size for p in snap.rglob('*') if p.is_file())
    require(shutil.disk_usage(parent).free>=minimum,'Insufficient free disk space')
    stage=Path(tempfile.mkdtemp(prefix='.servicedesk-stage-',dir=parent))
    try:
        copy_code(stage)
        php('instance-check.php','preflight',root=stage)
        local=stage/'config/local.php'; key=stage/'config/totp.key'
        if a.config:
            src=Path(a.config);trusted_file(src);shutil.copyfile(src,local)
        elif snap:
            shutil.copyfile(snap/'local.php',local)
        else:
            hosts=[h.lower() for h in a.host]
            require(hosts and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',h) for h in hosts),'Supply valid --host (no scheme or port)')
            # base64 avoids PHP string interpolation and quoting issues.
            import base64
            payload=base64.b64encode(json.dumps({'title':a.title,'timezone':a.timezone,'allowed_hosts':hosts,'attachments':{'enabled':a.attachments}},ensure_ascii=False).encode()).decode()
            local.write_text("<?php\nreturn json_decode(base64_decode('"+payload+"',true),true,512,JSON_THROW_ON_ERROR);\n")
        protect(local,0o640,0,33)
        if snap:
            shutil.copyfile(snap/'totp.key',key)
            dbpath=stage/'storage/database/servicedesk.sqlite';shutil.copyfile(snap/'database.sqlite',dbpath);protect(dbpath,0o600,33,33)
            for name in backup.attachment_rows(dbpath):
                dest=stage/'storage/attachments'/name;shutil.copyfile(snap/'attachments'/name,dest);protect(dest,0o600,33,33)
            verify_payload(stage, allow_history=upgrade, allow_upgrade_prefix=upgrade)
            # New session directory; reject all previously issued auth versions.
            with sqlite3.connect(dbpath) as db:
                db.execute('UPDATE users SET auth_version=auth_version+1')
        else:
            key.write_bytes(secrets.token_bytes(32))
        protect(key,0o640,0,33)
        php('instance-check.php','config',root=stage)
        php('database.php','migrate',root=stage)
        if not snap:
            require(sys.stdin.isatty(),'Interactive terminal required for first administrator password')
            first=getpass.getpass('First administrator password: ')
            second=getpass.getpass('Repeat password: ')
            require(first==second and '\n' not in first and '\r' not in first,'Passwords differ or contain line breaks')
            php('create-admin.php',a.login,a.full_name,root=stage,input=first+'\n')
            del first,second
        php('instance-check.php','check',root=stage)
        verify_payload(stage)
        dbpath=stage/'storage/database/servicedesk.sqlite';protect(dbpath,0o600,33,33)
        # Publish only after all checks. Serialize cooperating installers; never replace a target.
        require(not target.exists() and not target.is_symlink(),'Target appeared during setup')
        # Make file contents and directory entries durable before publication.
        for path in stage.rglob('*'):
            if path.is_file():
                with path.open('rb') as f: os.fsync(f.fileno())
        for path in sorted([stage, *(p for p in stage.rglob('*') if p.is_dir())],key=lambda p:len(p.parts),reverse=True):
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        stage.rename(target)
        fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        print('PASS: new instance prepared: '+str(target),flush=True)
        print('Configure a dedicated PHP-FPM pool and web root public/ before publishing. No existing instance modified.')
    finally:
        if stage.exists(): shutil.rmtree(stage)


def maintenance(a):
    root=Path(a.root).resolve(strict=True);directory=root/'config'
    require(directory.is_dir() and not directory.is_symlink() and directory.stat().st_uid==0 and not directory.stat().st_mode & 0o022,'Unsafe config directory')
    flag=directory/'maintenance.flag'
    if a.state=='status':
        print('ON' if flag.exists() or flag.is_symlink() else 'OFF');return
    ctl=os.open(directory/'.maintenance-control.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(ctl,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.state=='on':
            if not flag.exists() and not flag.is_symlink():
                fd=os.open(flag,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o644);os.close(fd);flag.chmod(0o644)
            trusted_file(flag)
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            deadline=time.monotonic()+a.timeout
            while True:
                try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
                except BlockingIOError:
                    require(time.monotonic()<deadline,'HTTP drain timeout; maintenance flag left unchanged');time.sleep(.1)
            if a.state=='off' and (flag.exists() or flag.is_symlink()):trusted_file(flag);flag.unlink()
            print('PASS: maintenance '+a.state+'; HTTP requests drained',flush=True)
        finally: os.close(fd)
    finally: os.close(ctl)


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    for name in ('install','restore'):
        cmd=sub.add_parser(name);cmd.add_argument('--target',required=True);cmd.add_argument('--config',help='Trusted root-owned PHP local config; overrides snapshot configuration')
        if name=='install':
            cmd.add_argument('--host',action='append',default=[]);cmd.add_argument('--title',default='Техническая поддержка');cmd.add_argument('--timezone',default='UTC');cmd.add_argument('--attachments',action='store_true');cmd.add_argument('--login',default='admin');cmd.add_argument('--full-name',default='Администратор')
        else:
            cmd.add_argument('--snapshot',required=True);cmd.add_argument('--allow-upgrade',action='store_true')
    cmd=sub.add_parser('maintenance');cmd.add_argument('state',choices=['on','off','status']);cmd.add_argument('--root',default=str(SOURCE));cmd.add_argument('--timeout',type=int,default=120)
    a=p.parse_args();require(os.geteuid()==0,'Run as root')
    if a.action=='maintenance':maintenance(a)
    else:
        parent=Path(a.target).absolute().parent.resolve(strict=True)
        require(parent.stat().st_uid==0 and not parent.stat().st_mode & 0o022,'Unsafe target parent')
        lock=os.open(parent/'.servicedesk-provision.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);provision(a)
        finally:os.close(lock)

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('ERROR: '+str(e),file=sys.stderr);sys.exit(1)
