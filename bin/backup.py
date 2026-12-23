#!/usr/bin/env python3
"""ServiceDesk coordinated DB and immutable attachment backup and restore verification."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

FILES = ('database.sqlite', 'local.php', 'totp.key', 'defaults.php', 'VERSION')
NAME = re.compile(r'^snapshot-\d{8}T\d{6}Z-[a-z0-9_]{8}$')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def secure_dir(p):
    require(p.is_dir() and not p.is_symlink() and p.stat().st_uid == 0
            and stat.S_IMODE(p.stat().st_mode) == 0o700, f'Unsafe private directory: {p}')


def regular(p):
    require(p.is_file() and not p.is_symlink(), f'Not a regular file: {p}')


def ro(path):
    regular(path)
    return sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=5)


def snapshot(src, dst):
    deadline = time.monotonic() + 60
    def progress(status, remaining, total):
        require(time.monotonic() < deadline, 'SQLite backup deadline exceeded')
    with ro(src) as source, sqlite3.connect(dst, timeout=5) as target:
        source.backup(target, pages=64, progress=progress, sleep=0.1)
    dst.chmod(0o600)


def migration_history(migrations):
    result=[]
    numbers=set()
    for p in sorted(migrations.glob('*.sql')):
        match=re.fullmatch(r'([0-9]{4})_[a-z0-9_]+',p.stem)
        require(match and int(match[1])>0 and match[1] not in numbers, 'Invalid or duplicate migration number')
        regular(p)
        require(p.read_bytes().strip(), 'Empty migration file')
        numbers.add(match[1])
        result.append((p.stem,digest(p)))
    return result


HISTORY_SQL = """CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY NOT NULL,
                    checksum TEXT NOT NULL
                        CHECK (length(checksum) = 64),
                    applied_at INTEGER NOT NULL
                ) STRICT"""
SCHEMA_SQL = """SELECT type,name,tbl_name,sql FROM sqlite_schema
WHERE NOT (type='table' AND name IN ('sqlite_stat1','sqlite_stat4'))
ORDER BY type,name"""


def check_db(path, migrations=None, *, allow_history=True, allow_upgrade_prefix=False, require_admin=False):
    with ro(path) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        require(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'SQLite integrity check failed')
        require(not db.execute('PRAGMA foreign_key_check').fetchall(), 'Foreign key violations')
        if migrations is None:
            return
        expected = migration_history(migrations)
        history = db.execute('SELECT version, checksum FROM schema_migrations ORDER BY version').fetchall()
        selected = migrations
        require(bool(expected and history), 'Missing migration history')
        active_baseline = expected[0][0] == '0001_baseline'
        if active_baseline and history == expected:
            pass  # Any complete, known baseline-based chain, including future migrations.
        elif active_baseline and allow_upgrade_prefix and history == expected[:len(history)]:
            pass  # Only explicit upgrades may accept a verified older baseline prefix.
        elif active_baseline and allow_history:
            selected = migrations.parent/'legacy-0.9'
            legacy = migration_history(selected)
            require(len(legacy)==14 and legacy[0][0]=='0001_users_and_settings'
                    and legacy[-1][0]=='0014_file_deletion_jobs' and history==legacy,
                    'Unsupported historical snapshot; full 0.9.4 schema required')
        else:
            require(history==expected and len(expected)==14
                    and expected[0][0]=='0001_users_and_settings'
                    and expected[-1][0]=='0014_file_deletion_jobs',
                    'Database migration checksums differ from known code')
        with sqlite3.connect(':memory:') as ref:
            ref.execute('PRAGMA foreign_keys=ON')
            ref.execute('PRAGMA trusted_schema=OFF')
            ref.execute(HISTORY_SQL)
            for version, checksum in history:
                sql=(selected/(version+'.sql')).read_text()
                require(digest(selected/(version+'.sql'))==checksum, 'Migration source changed')
                ref.executescript(sql)
            require(db.execute(SCHEMA_SQL).fetchall()==ref.execute(SCHEMA_SQL).fetchall(), 'Unexpected database schema')
        setting = db.execute("SELECT value_json FROM settings WHERE key='invitations.max_days'").fetchone()
        if setting is not None:
            try:
                days = json.loads(setting[0])
            except (TypeError, ValueError, RecursionError):
                raise RuntimeError('Invalid invitation lifetime setting') from None
            require(type(days) is int and 1 <= days <= 3650, 'Invalid invitation lifetime setting')
        api_setting = db.execute("SELECT value_json FROM settings WHERE key='api.control'").fetchone()
        if api_setting is not None:
            try:
                control = json.loads(api_setting[0])
            except (TypeError, ValueError, RecursionError):
                raise RuntimeError('Invalid API control setting') from None
            require(type(control) is dict and set(control) == {'enabled','ttl','generation'}
                    and type(control['enabled']) is bool and type(control['ttl']) is int
                    and 60 <= control['ttl'] <= 3600 and type(control['generation']) is str
                    and re.fullmatch(r'[a-f0-9]{32}',control['generation']) is not None, 'Invalid API control setting')
        if db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ad_identities'").fetchone():
            guid = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
            for domain, obj, login, epoch in db.execute('SELECT domain_guid,object_guid,directory_login,credential_epoch FROM ad_identities'):
                require(guid.fullmatch(domain) and guid.fullmatch(obj) and domain!='00000000-0000-0000-0000-000000000000' and obj!='00000000-0000-0000-0000-000000000000', 'Invalid AD identity GUID')
                require(re.fullmatch(r'[1-9][0-9]{0,18}',epoch), 'Invalid AD credential epoch')
                require(1 <= len(login) <= 384 and login.count('@')==1 and not any(ord(c)<32 or ord(c)==127 for c in login), 'Invalid AD directory login')
            require(not db.execute("SELECT 1 FROM ad_identities a JOIN users u ON a.user_id=u.id WHERE u.password_hash<>'!ad-managed' OR u.must_change_password<>0 LIMIT 1").fetchone(), 'Invalid AD password state')
            require(not db.execute("SELECT 1 FROM users u WHERE u.password_hash='!ad-managed' AND NOT EXISTS (SELECT 1 FROM ad_identities a WHERE a.user_id=u.id) LIMIT 1").fetchone(), 'Orphan AD identity marker')
        if require_admin:
            require(db.execute("SELECT 1 FROM users WHERE role='admin' AND is_active=1 AND password_hash<>'!ad-managed' LIMIT 1").fetchone(), 'No active local administrator')
        return db.execute('SELECT count(*) FROM user_totp').fetchone()[0]


KEY = re.compile(r'^[0-9a-f]{64}$')


def attachment_rows(dbpath):
    with ro(dbpath) as db:
        if not db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ticket_attachments'").fetchone():
            raise RuntimeError('Required attachment registry is missing')
        rows = db.execute('SELECT storage_key,size_bytes,sha256 FROM ticket_attachments').fetchall()
    result = {}
    for key, size, sha in rows:
        require(isinstance(key,str) and KEY.fullmatch(key) and isinstance(sha,str) and KEY.fullmatch(sha)
                and isinstance(size,int) and 1 <= size <= 33554432 and key not in result, 'Invalid attachment metadata')
        result[key] = {'bytes':size,'sha256':sha}
    return result


def file_record(path):
    regular(path)
    return {'bytes':path.stat().st_size,'sha256':digest(path)}


def manifest(path):
    result = {'format':1,'files':{n:file_record(path/n) for n in FILES}}
    directory = path/'attachments'
    if directory.exists():
        secure_dir(directory)
        result['format'] = 2
        result['attachments'] = {p.name:file_record(p) for p in sorted(directory.iterdir())}
    return result


def verify_manifest(path):
    secure_dir(path)
    stored = json.loads((path/'manifest.json').read_text())
    require(stored.get('format') in (1,2), 'Unknown backup format')
    names = set(FILES) | {'manifest.json'}
    if stored['format']==2: names.add('attachments')
    require(set(p.name for p in path.iterdir()) == names, 'Unexpected backup entries')
    for n in (*FILES, 'manifest.json'):
        p = path/n
        regular(p)
        require(p.stat().st_uid == 0 and stat.S_IMODE(p.stat().st_mode) == 0o600, 'Unsafe backup file permissions')
    if stored['format']==2:
        secure_dir(path/'attachments')
        for p in (path/'attachments').iterdir():
            require(KEY.fullmatch(p.name), 'Invalid snapshot attachment name')
            regular(p)
            require(p.stat().st_uid==0 and stat.S_IMODE(p.stat().st_mode)==0o600, 'Unsafe attachment copy permissions')
    require(stored == manifest(path), 'Backup manifest mismatch')
    require(stored.get('attachments',{}) == attachment_rows(path/'database.sqlite'), 'Attachment metadata and files differ')
    require((path/'totp.key').stat().st_size == 32, 'Wrong key size')


@contextmanager
def attachment_lock(root):
    directory = root/'storage/attachments'
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        deadline=time.monotonic()+15
        while True:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic()<deadline,'Attachment storage is busy; retry backup')
                time.sleep(.1)
        yield fd
    finally:
        os.close(fd)


def copy_attachments(fd, staging):
    expected=attachment_rows(staging/'database.sqlite')
    directory=staging/'attachments'; directory.mkdir(mode=0o700)
    for name, info in expected.items():
        # Do not let a compromised writable directory trick the root backup into
        # copying an arbitrary file via symlinks, devices, FIFOs or hard links.
        source=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        with os.fdopen(source,'rb') as src:
            st=os.fstat(src.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==33 and stat.S_IMODE(st.st_mode)==0o600 and st.st_size==info['bytes'], 'Unsafe or missing attachment')
            with (directory/name).open('xb') as dst:
                os.fchmod(dst.fileno(),0o600)
                shutil.copyfileobj(src,dst,1024*1024)
                dst.flush(); os.fsync(dst.fileno())
        require(file_record(directory/name)==info,'Attachment integrity mismatch')
    dfd=os.open(directory,os.O_DIRECTORY)
    try: os.fsync(dfd)
    finally: os.close(dfd)


PHP_VERIFY = r'''
require $argv[1] . '/app/Security/SecretCipher.php';
require $argv[1] . '/app/Database/Migrator.php';
foreach (['local.php', 'defaults.php'] as $name) {
    token_get_all(file_get_contents($argv[2] . '/' . $name), TOKEN_PARSE);
}
$c = ServiceDesk\Security\SecretCipher::fromFile($argv[2] . '/totp.key');
$db = new PDO('sqlite:' . $argv[2] . '/database.sqlite', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$db->exec('PRAGMA query_only = ON');
$db->exec('PRAGMA trusted_schema = OFF');
$m = new ServiceDesk\Database\Migrator($db, $argv[1].'/database/migrations');
$status=$m->status();
// The separately validated historical schema may legitimately report baseline pending.
if (in_array('pending',$status,true) && !is_file($argv[1].'/database/legacy-0.9/0014_file_deletion_jobs.sql')) throw new RuntimeException('Pending migration');
if (!$db->query("SELECT 1 FROM users WHERE role='admin' AND is_active=1 AND password_hash<>'!ad-managed' LIMIT 1")->fetchColumn()) throw new RuntimeException('No active administrator');
$n = 0;
foreach ($db->query('SELECT user_id, secret_ciphertext FROM user_totp') as $row) {
    $secret = $c->decrypt($row['secret_ciphertext'], (int)$row['user_id']);
    sodium_memzero($secret);
    $n++;
}
echo $n, PHP_EOL;
'''


def docker_php(container, code, *args, service=False):
    # Do not print stderr: configuration and database verification are secret-bearing.
    prefix = ['docker','exec','-u','33:33' if service else '0:0',container] if container else (['runuser','-u',pwd.getpwuid(33).pw_name,'-g',__import__('grp').getgrgid(33).gr_name,'--'] if service else [])
    result = subprocess.run([*prefix, 'php', '-d', 'display_errors=0', '-d', 'log_errors=0', '-r', code, *args],
                            capture_output=True, text=True, timeout=60)
    require(result.returncode == 0, 'PHP verification failed in container (no secrets printed)')
    return result.stdout.strip()


def require_tokenizer(container):
    # Check the same CLI identity that parses the snapshot, before staging any data.
    available = docker_php(container, "echo extension_loaded('tokenizer') && function_exists('token_get_all') ? 'OK' : 'MISSING';")
    require(available == 'OK', 'Missing PHP CLI dependency: tokenizer (token_get_all)')


def validate_snapshot_config(path, root, container, croot):
    # Use the same defaults and merge as instance.py restore. Never run snapshot
    # PHP as root. The temporary config is root-owned, read-only to the service;
    # it contains no database or TOTP key and is not in the web root.
    directory = root/'config'
    st = directory.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            'Unsafe configuration directory')
    with tempfile.TemporaryDirectory(prefix='.backup-config-', dir=directory) as tmp:
        scratch = Path(tmp)
        os.chown(scratch, 0, 33); scratch.chmod(0o750)
        local = scratch/'local.php'
        shutil.copyfile(path/'local.php', local)
        os.chown(local, 0, 33); local.chmod(0o640)
        require(digest(local) == digest(path/'local.php'), 'Snapshot configuration copy mismatch')
        result = docker_php(container, r"""
require $argv[1].'/app/autoload.php';
$defaults = require APP_ROOT.'/config/defaults.php';
$local = require $argv[2];
$c = ServiceDesk\Core\Configuration::merge($defaults,$local);
ServiceDesk\Core\Configuration::validatePortable($c);
echo 'OK';
""", croot, croot+'/'+local.relative_to(root).as_posix(), service=True)
        require(result == 'OK', 'Snapshot configuration is not portable')


def restore_check(path, root, container, croot):
    verify_manifest(path)
    validate_snapshot_config(path, root, container, croot)
    # A separate private directory, not the live DB and not the stored snapshot.
    with tempfile.TemporaryDirectory(prefix='.restore-check-', dir=path.parent) as tmp:
        copy = Path(tmp)
        for name in FILES:
            shutil.copyfile(path/name, copy/name)
            (copy/name).chmod(0o600)
        require(all(digest(copy/n) == digest(path/n) for n in FILES), 'Restore copy mismatch')
        if (path/'attachments').is_dir():
            target=copy/'attachments'; target.mkdir(mode=0o700)
            for name in attachment_rows(copy/'database.sqlite'):
                shutil.copyfile(path/'attachments'/name,target/name)
                (target/name).chmod(0o600)
            require({p.name:file_record(p) for p in target.iterdir()}==attachment_rows(copy/'database.sqlite'),'Restored attachment integrity mismatch')
        # Old verified snapshots with the known v1 baseline may be verified after additive migrations.
        # Creation still requires the exact current migration chain; restore upgrades are explicit.
        older = (copy/'VERSION').read_text().strip() in {'1.0.0','1.1.0-dev1','1.1.0-dev2','1.1.0-dev3'}
        count = check_db(copy/'database.sqlite', root/'database/migrations', allow_upgrade_prefix=older, require_admin=True)
        relative = copy.relative_to(root).as_posix()
        found = docker_php(container, PHP_VERIFY, croot, croot+'/'+relative)
        require(found == str(count), 'TOTP restore verification mismatch')
        print(f'PASS: isolated restore, integrity, foreign keys, migrations; TOTP secrets verified: {count}; attachments verified: {len(attachment_rows(copy/"database.sqlite"))}', flush=True)


def ensure_scope(root, container, croot):
    # Branding is not covered yet; attachment files use a coordinated write barrier.
    for name in ('branding',):
        p = root/'storage'/name
        require(p.is_dir() and not p.is_symlink(), f'Unexpected storage directory: {name}')
        require(not any(x.is_symlink() or not x.is_dir() for x in p.rglob('*')), f'{name} contains files; coordinated file backup required')
    check = docker_php(container, r'''
$c = require $argv[1] . '/app/bootstrap.php';
ServiceDesk\Core\Configuration::validatePortable($c);
$p = $c['database']['path'];
if (!str_starts_with($p, '/')) { $p = APP_ROOT . '/' . $p; }
echo realpath($p) === APP_ROOT . '/storage/database/servicedesk.sqlite' ? 'OK' : 'MISMATCH';
''', croot, service=True)
    require(check == 'OK', 'Configured database path differs from backup scope')


def create(root, dest, container, croot):
    ensure_scope(root, container, croot)
    sources = {'local.php': root/'config/local.php', 'totp.key': root/'config/totp.key',
               'defaults.php': root/'config/defaults.php', 'VERSION': root/'VERSION'}
    for p in sources.values(): regular(p)
    before = {n: digest(p) for n, p in sources.items()}
    staging = Path(tempfile.mkdtemp(prefix='.pending-', dir=dest))
    try:
        with attachment_lock(root) as fd:
            snapshot(root/'storage/database/servicedesk.sqlite', staging/'database.sqlite')
            check_db(staging/'database.sqlite', root/'database/migrations', allow_history=False, require_admin=True)
            # Need space for the staged files plus their separate verification copy.
            expected=attachment_rows(staging/'database.sqlite')
            needed=2*sum(v['bytes'] for v in expected.values())+(staging/'database.sqlite').stat().st_size+64*1024*1024
            require(shutil.disk_usage(dest).free>=needed,'Insufficient space for snapshot and verification copy')
            copy_attachments(fd,staging)
        with ro(staging/'database.sqlite') as db:
            actual=db.execute('SELECT version,checksum FROM schema_migrations ORDER BY version').fetchall()
            require(actual==[(p.stem,digest(p)) for p in sorted((root/'database/migrations').glob('*.sql'))],'Current backup migration mismatch')
        for n, p in sources.items():
            shutil.copyfile(p, staging/n)
            (staging/n).chmod(0o600)
        require(all(digest(p) == before[n] == digest(staging/n) for n,p in sources.items()), 'Configuration changed during backup')
        ensure_scope(root, container, croot)
        (staging/'manifest.json').write_text(json.dumps(manifest(staging), indent=2)+'\n')
        (staging/'manifest.json').chmod(0o600)
        restore_check(staging, root, container, croot)
        for p in staging.iterdir():
            if p.is_dir(): continue
            with p.open('rb') as f: os.fsync(f.fileno())
        fd = os.open(staging, os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        suffix = staging.name.removeprefix('.pending-')
        final = dest/('snapshot-'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+suffix)
        require(not final.exists(), 'Snapshot name collision')
        staging.rename(final)
        fd = os.open(dest, os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        print('PASS: backup published: '+str(final), flush=True)
        return final
    finally:
        if staging.exists(): shutil.rmtree(staging)


def prune(dest, keep, days=14):
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
    for p in sorted(dest.iterdir()):
        if p == keep or not NAME.fullmatch(p.name) or p.is_symlink() or not p.is_dir(): continue
        try:
            timestamp = dt.datetime.strptime(p.name.split('-')[1], '%Y%m%dT%H%M%SZ').replace(tzinfo=dt.timezone.utc)
        except ValueError:
            print('WARNING: invalid snapshot date, retained: '+p.name, flush=True)
            continue
        if timestamp >= cutoff: continue
        # Never remove unknown, damaged, or manually created directory contents.
        try: verify_manifest(p)
        except (OSError, RuntimeError, ValueError):
            print('WARNING: old backup not pruned: '+p.name, flush=True)
            continue
        shutil.rmtree(p)
        print('Pruned: '+p.name, flush=True)


def publish_status(root, status):
    # Config is a root-owned, non-writable-to-PHP directory, mounted read-only in FPM.
    directory=root/'config'
    require(directory.is_dir() and not directory.is_symlink() and directory.stat().st_uid==0 and not directory.stat().st_mode & 0o022, 'Unsafe backup status directory')
    path=directory/'backup-status.json'; previous={}
    if path.exists() or path.is_symlink():
        regular(path)
        require(path.stat().st_uid==0 and path.stat().st_size<=4096,'Unsafe backup status file')
        try: previous=json.loads(path.read_text())
        except (ValueError,OSError): previous={}
    now=int(time.time()); last=previous.get('last_success') if isinstance(previous,dict) else None
    if status=='ok':last=now
    record={'status':status,'at':now,'last_success':last if type(last) is int else None}
    fd,temp=tempfile.mkstemp(prefix='.backup-status-',dir=directory)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(record,f);f.write('\n');f.flush();os.fchown(f.fileno(),0,33);os.fchmod(f.fileno(),0o640);os.fsync(f.fileno())
        os.replace(temp,path)
        dfd=os.open(directory,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(temp):os.unlink(temp)


def inspect_orphans(root):
    dbpath=root/'storage/database/servicedesk.sqlite'
    with attachment_lock(root) as fd:
        check_db(dbpath,root/'database/migrations',allow_history=False,require_admin=True)
        references=attachment_rows(dbpath)
        report={'unreferenced_files':0,'unreferenced_bytes':0,'unexpected_entries':0}
        for name in os.listdir(fd):
            if name in references:
                continue
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if KEY.fullmatch(name) and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==33 and stat.S_IMODE(st.st_mode)==0o600:
                report['unreferenced_files']+=1
                report['unreferenced_bytes']+=st.st_size
            else:
                report['unexpected_entries']+=1
        return report


def print_orphan_report(root):
    report=inspect_orphans(root)
    prefix='WARNING' if report['unreferenced_files'] or report['unexpected_entries'] else 'INFO'
    print(prefix+': attachment inventory (read-only): '+json.dumps(report,sort_keys=True),flush=True)


def retry_deletions(container,croot):
    code=r"""$c=require $argv[1].'/app/bootstrap.php';$db=ServiceDesk\Database\Database::connect($c['database']);echo (new ServiceDesk\Services\CleanupService($db,APP_ROOT.'/storage/attachments'))->retry(),PHP_EOL;"""
    prefix=['docker','exec','-u','33:33',container] if container else ['runuser','-u',pwd.getpwuid(33).pw_name,'-g',__import__('grp').getgrgid(33).gr_name,'--']
    result=subprocess.run([*prefix,'php','-d','display_errors=0','-d','log_errors=0','-r',code,croot],capture_output=True,text=True,timeout=60)
    require(result.returncode==0 and result.stdout.strip().isdigit(),'File deletion retry failed')
    print('Pending file deletion jobs: '+result.stdout.strip(),flush=True)
    require(int(result.stdout.strip())==0,'File deletion jobs remain; retry on next run')

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=['create','verify','inspect-orphans'])
    ap.add_argument('snapshot', nargs='?')
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument('--container', default='', help='Optional PHP container name; native PHP is the default')
    ap.add_argument('--native', action='store_true', help='Use host PHP CLI, with service UID/GID 33')
    ap.add_argument('--container-root', help='Absolute instance path inside an explicitly selected container')
    a = ap.parse_args()
    os.umask(0o077)
    require(os.geteuid() == 0, 'Run on host as root')
    root = a.root.resolve()
    require(not (a.native and a.container), 'Choose native PHP or an explicit container, not both')
    if a.container:
        require(a.container_root and Path(a.container_root).is_absolute(), 'Container mode requires --container-root with an absolute path')
    else:
        require(a.container_root is None, '--container-root requires --container')
        a.container_root = str(root)
    if a.action=='inspect-orphans':
        require(a.snapshot is None, 'Unexpected snapshot argument')
        print_orphan_report(root)
        return
    parent = root/'storage/backups'; secure_dir(parent)
    dest = parent/'snapshots'
    dest.mkdir(mode=0o700, exist_ok=True); secure_dir(dest)
    with os.fdopen(os.open(dest/'.lock', os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR, 0o600), 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.action == 'create':
            require(a.snapshot is None, 'Unexpected snapshot argument')
            publish_status(root,'running')
            try:
                require_tokenizer(a.container)
                final = create(root, dest, a.container, a.container_root)
                publish_status(root,'ok')  # the verified snapshot is durable, even if later cleanup fails
                prune(dest, final)
                retry_deletions(a.container,a.container_root)
                print_orphan_report(root)
            except BaseException:
                publish_status(root,'error')
                raise
        else:
            require(a.snapshot is not None and NAME.fullmatch(a.snapshot), 'Specify snapshot directory name')
            require_tokenizer(a.container)
            restore_check(dest/a.snapshot, root, a.container, a.container_root)


if __name__ == '__main__':
    try: main()
    except (Exception, KeyboardInterrupt) as e:
        print('ERROR: '+str(e), file=sys.stderr); sys.exit(1)
