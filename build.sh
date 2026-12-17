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
export SOURCE_DATE_EPOCH=1767225600
dpkg-deb --root-owner-group -Zxz --build "$d" "zjunet-ng_$version"_all.deb
