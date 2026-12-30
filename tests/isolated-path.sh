#!/bin/bash
# Run as an ordinary Debian login. No network privileges on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# == 0 ]];then
 [[ $EUID != 0 ]]
 export ORIGINAL_NS=$(readlink /proc/self/ns/net)
 exec unshare -Urnpf --mount --propagation private --mount-proc bash tests/isolated-path.sh child
fi
[[ $$ == 1 && $EUID == 0 && "$ORIGINAL_NS" != "$(readlink /proc/self/ns/net)" && $(ip -o link|wc -l) == 1 ]]
mount -t sysfs -o ro sysfs /sys
python3 -IB - <<'PY'
from unittest.mock import patch
import sys,tempfile,os
from pathlib import Path
sys.path.insert(0,"src")
import core as c, networkd as n, pathguard as pg, manager as m, guard as g
os.umask(0o077)
def ip(*a):c.run("ip","-4",*a)
for dev in ('eth9','ppp0','foreign'):
 ip("link","add",dev,"type","dummy")
 ip("link","set",dev,"up")
ip("addr","add","192.0.2.20/24","dev","eth9")
ip("addr","add","198.51.100.2/32","dev","ppp0")
ip("route","add","default","dev","ppp0")
ip("route","add","default","via","192.0.2.1","dev","eth9","proto","static","metric","600")
nets=["203.0.113.0/24","198.18.0.0/15"]
for net in nets:ip("route","add",net,"via","192.0.2.1","dev","eth9","proto","static")
base=b"[Match]\nName=eth9\n[Network]\nAddress=192.0.2.20/24\nGateway=192.0.2.1\n"
raw=n.propose(base,nets)
with tempfile.TemporaryDirectory() as td:
 d=Path(td); f=d/"eth9.network"; f.write_bytes(raw)
 p=dict(n.static(raw),backend="networkd",mode="safe",kind="migrate",network_file=str(f),network_hash=c.digest(raw),ppp="ppp0",lns="203.0.113.9")
 c.STATE=c.ROOT=d
 p.update(old_network_hash=c.digest(base),had_fallback=False)
 c.save(d/"network.before",base)
 n.active=lambda lan:str(f)
 n.file_data=lambda path:c.secure(path,False)
 real=c.run
 def fake(*a,**kw):
  if a[0]=='systemctl':return b''
  return real(*a,**kw)
 c.run=fake
 before=c.routes("show","default")
 pg.configure(p,True,False)
 assert not pg.enabled() and not pg.pins(p)
 pg.configure(p,True,True)
 assert pg.protected(p) and pg.drop(p).parent.stat().st_mode & 0o777 == 0o755
 assert c.routes('show','default')==before
 for _ in range(2):
  ip("link","set","eth9","down")
  assert c.via(p["lns"]) is None and c.via("1.1.1.1")=="ppp0" and pg.pins(p)=={True}
  assert pg.reconcile(p) in ("address-or-gateway","carrier-down")
  ip("link","set","eth9","up")
  if not c.ppp_addresses('eth9'):ip('addr','add',p['cidr'],'dev','eth9')
  assert pg.reconcile(p)=='ready'
  assert c.via(p["lns"])=="eth9" and c.via("198.18.0.1")=="eth9" and c.via("1.1.1.1")=="ppp0"
  assert c.routes("show","default")==before
 ip("route","del",nets[0])
 ip("route","add",nets[0],"dev","foreign")
 try:pg.reconcile(p)
 except c.Error:pass
 else:raise AssertionError('foreign route accepted')
 assert c.via('203.0.113.10')=='foreign'
 ip('route','del',nets[0])
 pg.reconcile(p)
 ip("route","del","default","dev","ppp0")
 m.fix(p)
 assert c.via('1.1.1.1')=='ppp0'
 # A networkd daemon still using its old Gateway= stanza can return
 # with no campus routes, only a metric-zero default and the LNS sentinel.
 ip('route','del','default','dev','ppp0')
 for interrupted in [False,True]:
  ip("link","set","eth9","down")
  ip("link","set","eth9","up")
  if not c.ppp_addresses("eth9"):ip("addr","add",p["cidr"],"dev","eth9")
  ip("route","add","default","via",p["gw"],"dev","eth9","proto","static")
  assert c.via(p['lns']) is None and pg.pins(p)=={True}
  if interrupted:ip("route","add","default","via",p["gw"],"dev","eth9","proto","static","metric","600")
  try:pg.reconcile(p,False)
  except c.Error:pass
  else:raise AssertionError("read-only plan altered stale gateway")
  assert c.physical("ppp0")[0].get("metric",0)==0
  assert pg.reconcile(p)=="ready"
  assert c.via(p["lns"])=="eth9" and c.wired(p) and pg.protected(p)
  assert len(c.physical("ppp0"))==1 and c.physical("ppp0")[0]["metric"]==600
 m.fix(p)
 assert c.via("1.1.1.1")=="ppp0"
 print("PASS old Gateway= replay and interrupted recovery")
 pg.configure(p,False,True)
 assert not pg.enabled() and not pg.pins(p) and not pg.drop(p).exists() and f.read_bytes()==raw
 assert c.via(p['lns'])=='eth9'
 print("PASS isolated LNS protection, link down/up x2, conflict refusal, PPP default repair, rollback")
PY
