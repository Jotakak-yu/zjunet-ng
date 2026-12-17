#!/bin/bash
# Run only on a disposable Linux build machine as root.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# = 0 ]]; then
    export BEFORE_MNT=$(readlink /proc/self/ns/mnt)
    export BEFORE_NET=$(readlink /proc/self/ns/net)
    exec unshare --mount --propagation private --net --pid --fork --mount-proc bash tests/isolated-members.sh inner
fi
[[ $$ == 1 && $EUID == 0 && "$BEFORE_MNT" != "$(readlink /proc/self/ns/mnt)" && "$BEFORE_NET" != "$(readlink /proc/self/ns/net)" ]]
mount -t tmpfs -o mode=1777,size=20M tmpfs /tmp
mount -t tmpfs -o mode=700,size=8M tmpfs /var/lib/systemd
mount -t tmpfs -o mode=755,size=8M tmpfs /run
systemd-creds setup
printf '%s\n' 'root:x:0:0::/root:/bin/bash' 'one:x:41701:41701::/home/one:/bin/bash' 'two:x:41702:41702::/home/two:/bin/bash' 'svc:x:41703:41703::/nonexistent:/usr/sbin/nologin' >/tmp/test.passwd
mount --bind /tmp/test.passwd /etc/passwd
python3 -IB - <<'PY'
import os,socket,sys,json,contextlib
from pathlib import Path
sys.path.insert(0,str(Path('src').resolve()))
import members as b, core as c, manager as m
c.ROOT=Path('/tmp/ng')
c.STATE=Path('/tmp/state')
b.BASE=c.ROOT/'members'
m.PENDING=c.ROOT/'transaction'
b.LEASE=Path('/run/demo-owner')
c.folder(c.ROOT)
c.dump(c.ROOT/'profile.json',{'ppp':'ppp0'})
b.guest_state=lambda:False
c.service=lambda prop:'active'
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.bind(b.SOCK)
os.chmod(b.SOCK,0o666)
s.listen()
s.settimeout(8)
def request(uid,op,/,**extra):
    pid=os.fork()
    if pid==0:
        try:
            Path('/proc/self/loginuid').write_text(str(uid))
            os.setgroups([]);os.setgid(uid);os.setuid(uid)
            z=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            z.connect(b.SOCK);z.sendall(json.dumps(dict(op=op,**extra)).encode());z.shutdown(socket.SHUT_WR)
            ok,msg=b.read(z)
            os._exit(0 if ok else 2)
        except BaseException as e:
            os.write(2,(type(e).__name__+'\n').encode());os._exit(3)
    conn,_=s.accept()
    srv=os.fork()
    if not srv:
        os.dup2(conn.fileno(),0);b.serve();os._exit(0)
    conn.close()
    assert os.waitpid(srv,0)[1]==0
    code=os.waitpid(pid,0)[1]>>8
    assert code in (0,2),code
    return code==0
fake=m.options(b'DemoOnly',b'NotARealPassword').decode()
assert request(41701,'add',raw=fake)
assert request(41701,'list')
assert not request(41702,'delete')
assert not request(41702,'list',uid=41701)
assert not request(41703,'list')
assert request(41702,'add',raw=fake)
assert not request(41701,'disconnect')
assert not request(41702,'connect')
assert request(41701,'delete')
assert len(list(b.BASE.glob('*.cred')))==1
assert request(41702,'delete')
assert not list(b.BASE.glob('*.cred'))
print('PASS Unix peer credentials, two UIDs, real host encryption, isolation, service account refusal, occupied session and deletion')
PY
