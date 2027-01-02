FROM scratch AS base
ADD runtime.tar.gz /
ENV PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/tmp
USER 10001:10001

FROM base AS installer
COPY wheels/ /wheels/
COPY requirements.lock server.py request.py /
RUN set -eu; \
    export PYTHONPATH=$(echo /wheels/pip-*.whl) SOURCE_DATE_EPOCH=1767225600; \
    python -m pip --isolated install --no-index --no-deps --no-cache-dir --no-compile \
        --only-binary=:all: --require-hashes --find-links=/wheels --prefix=/tmp/target/usr -r /requirements.lock; \
    PYTHONPATH=/tmp/target/usr/lib/python3.14/site-packages:$PYTHONPATH python -m pip --isolated check --disable-pip-version-check; \
    busybox mkdir -p /tmp/target/opt/epsilon; \
    busybox cp /server.py /request.py /tmp/target/opt/epsilon/; \
    busybox chmod 0444 /tmp/target/opt/epsilon/*.py; \
    busybox find /tmp/target -exec /bin/busybox touch -h -t 202601010000.00 {} +

FROM base
COPY --from=installer --chown=0:0 /tmp/target/ /
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "-I", "/opt/epsilon/server.py"]
