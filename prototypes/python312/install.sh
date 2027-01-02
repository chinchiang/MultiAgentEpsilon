set -eu
export PATH=/sbin:/bin:/usr/bin:/usr/sbin
exec 3>&1 1>&2
cd /inputs/x86_64
sha256sum -c SHA256SUMS
key=/etc/apk/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub
echo "207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f  $key" | sha256sum -c -
mkdir -p /rootfs/etc/apk/keys /rootfs/var/cache/apk /rootfs/lib/apk/db
cp "$key" /rootfs/etc/apk/keys/
apk --keys-dir /rootfs/etc/apk/keys --no-network --repositories-file /dev/null verify ./*.apk
echo /inputs > /rootfs/etc/apk/repositories
apk --no-network --root /rootfs --initdb --arch x86_64 --no-scripts add $(cat versions)
cd /rootfs
rm var/log/apk.log etc/apk/repositories
mkdir -p tmp
chmod 1777 tmp
if test -f /inputs/compiler; then
    busybox --list-full | while read -r app; do
        test -e "$app" || test -L "$app" || ln -s /bin/busybox "$app"
    done
fi
if test -f usr/bin/python3.14; then
    rm -r usr/lib/python3.14/ensurepip
fi
find . -exec touch -h -t 202601010000.00 {} +
tar -czf - . >&3
