FROM scratch
ADD rootfs.tar /
ENV PATH=/usr/libexec/postgresql17:/bin:/usr/bin LANG=C PGDATA=/var/lib/postgresql/data
USER 70:70
ENTRYPOINT ["/bin/sh","/entrypoint.sh"]
