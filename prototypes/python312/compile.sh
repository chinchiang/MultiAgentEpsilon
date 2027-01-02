set -eu
cd /tmp
tar -xJf /inputs/Python-3.12.16.tar.xz
cd Python-3.12.16
CFLAGS="-O2 -g0" ./configure --prefix=/usr/local --without-ensurepip --disable-test-modules --with-system-expat
make -j8
make install DESTDIR=/tmp/dest
cd /tmp/dest/usr/local
ln -s python3 bin/python
export PYTHONPATH=$(echo /inputs/wheels/pip-*.whl)
bin/python -m pip --isolated install --disable-pip-version-check --no-index --only-binary=:all: --no-compile \
    --no-cache-dir --no-deps --require-hashes --find-links=/inputs/wheels --prefix=/tmp/dest/usr/local -r /inputs/requirements.lock
bin/python -m pip --isolated check --disable-pip-version-check
rm -rf include lib/python3.12/ensurepip lib/python3.12/config-* lib/libpython*.a
find lib -name "*.pyc" -delete
mkdir -p /tmp/dest/opt/epsilon
cp /inputs/server.py /inputs/request.py /tmp/dest/opt/epsilon/
chmod 0444 /tmp/dest/opt/epsilon/*.py
cd /tmp/dest
find . -exec touch -h -t 202601010000.00 {} +
