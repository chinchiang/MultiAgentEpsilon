FROM scratch AS compiler
ADD compiler.tar.gz /
COPY inputs/ /inputs/
ENV PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin SOURCE_DATE_EPOCH=1767225600 HOME=/tmp
USER 10001:10001
RUN ["/bin/sh", "/inputs/compile.sh"]

FROM scratch
ADD runtime.tar.gz /
COPY --from=compiler --chown=0:0 /tmp/dest/ /
ENV PATH=/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python", "-I", "/opt/epsilon/server.py"]
