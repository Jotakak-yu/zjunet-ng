#!/bin/bash
# Exercise unpack, configuration and purge in an ephemeral Debian database.
set -euo pipefail
if [[ $EUID != 0 ]]; then
    exec unshare --user --map-root-user --net --pid --fork --mount-proc bash "$0" "$@"
fi
[[ $$ == 1 && $(awk 'NR==1{print $2}' /proc/self/uid_map) != 0 ]]
new=$(realpath "$1"); old=$(realpath "$2")
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d"/{bin,dev,usr/bin,var/lib/dpkg/{updates,info,triggers},etc/ppp/peers}
touch "$d/var/lib/dpkg/status" "$d/dev/null"
cp /bin/dash "$d/bin/sh"; cp /usr/bin/cat "$d/usr/bin/"
for file in $(ldd /bin/dash /usr/bin/cat | awk '/=> \//{print $3} /^[[:space:]]+\//{print $1}' | sort -u); do cp -L --parents "$file" "$d"; done
echo preserved > "$d/etc/ppp/peers/fixture"
pkg() { dpkg --root="$d" --force-depends "$@" >/dev/null; }
pkg -i "$old"
pkg -i "$new"
test -x "$d/usr/bin/zjunet" && test -x "$d/usr/bin/zjunet-ng"
"$d/usr/bin/zjunet-ng" version
pkg --purge zjunet
test ! -e "$d/usr/bin/zjunet" && test -x "$d/usr/bin/zjunet-ng"
pkg -i "$old"
test -x "$d/usr/bin/zjunet"
pkg --purge zjunet-ng
test ! -e "$d/usr/bin/zjunet-ng" && test -x "$d/usr/bin/zjunet"
grep -qx preserved "$d/etc/ppp/peers/fixture"
echo "PASS isolated dpkg: coexistence, purge, restore, uninstall, PPP preserved"
