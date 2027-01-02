export PATH=/sbin:/bin:/usr/bin:/usr/sbin
set -eu
exec 3>&1 1>&2
cd /inputs/cache
sha256sum -c /inputs/SHA256SUMS
key=/etc/apk/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub
echo "207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f  $key" | sha256sum -c -
mkdir -p /rootfs/etc/apk/keys /rootfs/var/cache/apk /rootfs/lib/apk/db
cp "$key" /rootfs/etc/apk/keys/
apk --keys-dir /rootfs/etc/apk/keys --no-network --repositories-file /dev/null verify */x86_64/*.apk
printf '/inputs/cache/main\n/inputs/cache/community\n' > /rootfs/etc/apk/repositories
apk --no-network --root /rootfs --initdb --arch x86_64 --no-scripts add $(cat /inputs/versions)
cd /rootfs; rm etc/apk/repositories var/log/apk.log
printf 'root:x:0:0:root:/root:/bin/sh\npostgres:x:70:70:PostgreSQL:/var/lib/postgresql:/bin/sh\n' > etc/passwd
printf 'root:x:0:\npostgres:x:70:\n' > etc/group
mkdir -p run/postgresql var/lib/postgresql/data tmp; chmod 1777 tmp
chgrp 70 var/lib/postgresql; chmod 750 var/lib/postgresql
test -e var/run || ln -s ../run var/run
ln -sf busybox bin/cat; cp /inputs/entrypoint.sh entrypoint.sh
find . -exec touch -h -t 202601010000.00 {} +
tar -cf - . >&3
