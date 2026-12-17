#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 022
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d/DEBIAN" "$d/usr/bin" "$d/usr/lib/zjunet-ng" "$d/lib/systemd/system" "$d/usr/share/doc/zjunet-ng"
install -m644 packaging/control "$d/DEBIAN/control"
install -m755 packaging/prerm "$d/DEBIAN/prerm"
install -m644 src/*.py "$d/usr/lib/zjunet-ng/"
install -m755 src/cli.py "$d/usr/lib/zjunet-ng/cli.py"
ln -s ../lib/zjunet-ng/cli.py "$d/usr/bin/zjunet-ng"
install -m644 packaging/zjunet-ng*.service packaging/zjunet-ng*.timer packaging/zjunet-ng*.socket "$d/lib/systemd/system/"
install -m644 LICENSE.md "$d/usr/share/doc/zjunet-ng/copyright"
install -m644 README.md "$d/usr/share/doc/zjunet-ng/"
chmod 755 "$d"
version=$(awk '/^Version:/ {print $2}' packaging/control)
# Keep builds reproducible without matching the mtime of same-sized Python
# sources from a previous release. Older installations may contain .pyc files.
epoch=$(awk -F. 'NF == 3 && $2 < 1000 && $3 < 1000 {print 1000000*$1+1000*$2+$3}' <<EOF
$version
EOF
)
test -n "$epoch"
export SOURCE_DATE_EPOCH=$((1767225600 + epoch))
dpkg-deb --root-owner-group -Zxz --build "$d" "zjunet-ng_$version"_all.deb
