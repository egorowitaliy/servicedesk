#!/usr/bin/env python3
"""Read verified HTTPS leaf; optionally install an explicitly approved local CBT pin.
No HTTP request, no credentials. Requires a dedicated leaf (one DNS SAN)."""
import argparse, hashlib, ipaddress, os, re, socket, ssl, stat, subprocess, tempfile
from pathlib import Path

def need(ok,msg):
    if not ok: raise RuntimeError(msg)

def endpoint(host, connect, ca):
    need(re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',host) and '..' not in host,'Invalid host')
    if connect: ipaddress.ip_address(connect)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca))
    with socket.create_connection((connect or host,443),timeout=10) as raw:
        with context.wrap_socket(raw,server_hostname=host) as tls:
            cert=tls.getpeercert();der=tls.getpeercert(binary_form=True)
    need(cert.get('subjectAltName')==(('DNS',host),),'Dedicated certificate required: exactly one matching DNS SAN')
    return derive(host,der)

def derive(host, der):
    t=subprocess.run(['openssl','x509','-inform','DER','-noout','-text'],input=der,capture_output=True,check=True,timeout=10).stdout.decode('ascii','replace')
    xs=re.findall(r'^\s*Signature Algorithm: ([^\s]+)\s*$',t,re.M)
    need(len(xs)==2 and xs[0]==xs[1],'Ambiguous certificate signature algorithm')
    # Explicit approved algorithm mapping; unsupported PSS/EdDSA fail closed.
    algo=xs[0].lower()
    allowed={**{a+'withrsaencryption':a for a in ('md5','sha1','sha256','sha384','sha512')},**{'ecdsa-with-'+a:a for a in ('sha1','sha256','sha384','sha512')}}
    need(algo in allowed,'Unsupported signature algorithm: '+algo)
    digest=allowed[algo];digest='sha256' if digest in ('md5','sha1') else digest
    return hashlib.sha256(der).hexdigest(),host+' '+hashlib.new(digest,der).hexdigest()+'\n',digest

def install(pin,text):
    need(os.geteuid()==0,'Root required')
    d=pin.parent;s=d.stat()
    need(d.resolve()==d and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==33 and stat.S_IMODE(s.st_mode)==0o750,'Expected protected root:33 0750 pin directory')
    if pin.exists() or pin.is_symlink():
        s=pin.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==33 and stat.S_IMODE(s.st_mode)==0o440,'Unsafe existing pin')
    fd,tmp=tempfile.mkstemp(prefix='.tls-endpoint-',dir=d)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(text.encode('ascii'));f.flush();os.fchown(f.fileno(),0,33);os.fchmod(f.fileno(),0o440);os.fsync(f.fileno())
        os.replace(tmp,pin)
        fd=os.open(d,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--host',required=True);p.add_argument('--connect');p.add_argument('--ca',required=True,type=Path)
    p.add_argument('--write',type=Path);p.add_argument('--approve-leaf-sha256')
    a=p.parse_args()
    fp,pin,algorithm=endpoint(a.host,a.connect,a.ca)
    print('Verified leaf SHA256='+fp);print('Endpoint digest algorithm='+algorithm);print('Pin='+pin.rstrip())
    if a.write:
        need(a.approve_leaf_sha256==fp,'Explicit exact leaf approval required; pin unchanged')
        need(a.write.is_absolute() and a.write.name=='tls-server-end-point','Invalid pin path')
        install(a.write,pin)
        print('PASS: protected pin published')
    else: print('PASS: TLS endpoint preflight (no writes)')
if __name__=='__main__':
    main()
