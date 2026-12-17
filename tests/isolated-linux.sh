#!/bin/bash
# In a disposable Linux build environment, with util-linux, iproute2 and systemd.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$#" == 0 ]]; then
    export NG_TEST_NET=$(readlink /proc/self/ns/net)
    export NG_TEST_MNT=$(readlink /proc/self/ns/mnt)
    exec unshare --mount --propagation private --net --pid --fork --mount-proc bash tests/isolated-linux.sh child
fi
[[ $$ == 1 && $EUID == 0 && "$NG_TEST_NET" != "$(readlink /proc/self/ns/net)" && "$NG_TEST_MNT" != "$(readlink /proc/self/ns/mnt)" ]]
[[ $(ip -o link | wc -l) = 1 ]]
mount -t sysfs -o ro sysfs /sys
mount -t tmpfs -o mode=700,size=8M tmpfs /var/lib/systemd
mount -t tmpfs -o mode=755,size=8M tmpfs /run
mount -t tmpfs -o mode=1777,size=16M tmpfs /tmp
systemd-creds setup
ip link add eth9 type dummy
ip link set eth9 up
ip addr add 192.0.2.20/24 dev eth9
ip route add default via 192.0.2.1 dev eth9 metric 100
ip route add 198.51.100.0/24 via 192.0.2.1 dev eth9
ip link add ppp0 type dummy
ip link set ppp0 up
ip addr add 203.0.113.19/32 dev ppp0
ip link add tun0 type dummy
ip link set tun0 up
ip rule add pref 1000 fwmark 1 table 100
ip route add default dev tun0 table 100
python3 -IB - <<'PY'
import os,sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path('src').resolve()))
import core as c,manager as m,guard as g
assert os.getpid()!=1 and os.readlink('/proc/self/ns/net')!=os.environ['NG_TEST_NET']
c.ROOT=Path('/tmp/private')
c.STATE=Path('/tmp/state')
c.folder(c.ROOT)
c.folder(c.STATE)
raw=m.options(b'demo',b'OnlyDummy123')
enc=m.sealed(raw)
assert raw not in enc
f=c.ROOT/'test.cred'
c.save(f,enc)
assert m.crypt('decrypt',c.secure(f))==raw
try: m.crypt('decrypt',enc,'wrong-name')
except c.Error: pass
else: raise AssertionError('name binding')
print('PASS real host-key encryption and wrong-name rejection')
p=dict(ppp='ppp0',lan='eth9',uuid='fake',gw='192.0.2.1',metric=100,lns='198.51.100.9',nets=['198.51.100.0/24'],mode='safe')
orig=c.get
def fixture(*a):
    if a[0]=='nmcli':return 'fake'
    return orig(*a)
with patch.object(c,'get',fixture),patch.object(c,'pids',return_value=(99,)),patch.object(c,'cmdfile',return_value=True):
    assert c.wired(p)
    with patch.object(g.time,'monotonic',return_value=100):g.tick(p,True)
    assert c.via('1.1.1.1')=='eth9'
    with patch.object(g.time,'monotonic',return_value=165):g.tick(p,True)
    assert c.via('1.1.1.1')=='ppp0'
    assert c.via('1.1.1.1','mark','1')=='tun0'
    assert c.via(p['lns'])=='eth9'
    c.run('ip','route','del','default','dev','ppp0')
    c.run('ip','route','add','default','dev','tun0','metric','7')
    assert g.inspect(p)=='check-lan'
    assert c.via('1.1.1.1')=='tun0'
    (c.ROOT/'paused').touch()
    assert g.inspect(p)=='paused'
print('PASS real kernel: guarded missing-route repair, policy routing and manual pause')
PY
