set -eu
umask 077
[ "$POSTGRES_USER" = epsilon ] && [ "$POSTGRES_DB" = epsilon_fixture ] || exit 64
[ -n "${POSTGRES_PASSWORD:-}" ] && [ "${#POSTGRES_PASSWORD}" = 48 ] || exit 64
case "$POSTGRES_PASSWORD" in *[!0-9a-f]*) exit 64 ;; esac
if [ "$#" = 0 ]; then
    set -- -c 'listen_addresses=*'
else
    [ "$#" = 4 ] && [ "$1" = -c ] && [ "$2" = hba_file=/etc/epsilon-pg_hba.conf ] &&
        [ "$3" = -c ] && [ "$4" = listen_addresses= ] &&
        [ "$POSTGRES_INITDB_ARGS" = --auth-local=scram-sha-256 ] || exit 64
fi
export PGPASSWORD="$POSTGRES_PASSWORD"
unset POSTGRES_PASSWORD PGHOST
busybox chmod 700 "$PGDATA"
printf '%s\n' "$PGPASSWORD" | initdb -D "$PGDATA" -U epsilon --encoding=UTF8 --locale=C \
    --auth-local=scram-sha-256 --auth-host=scram-sha-256 --pwfile=/dev/stdin
printf 'local all all scram-sha-256\nhost all all all scram-sha-256\n' > "$PGDATA/pg_hba.conf"
pg_ctl -D "$PGDATA" -w -t 20 -o "-c listen_addresses='' -c unix_socket_directories=/tmp" start
trap 'pg_ctl -D "$PGDATA" -m fast -w stop' EXIT
createdb -h /tmp -U epsilon epsilon_fixture
unset PGPASSWORD
trap - EXIT
pg_ctl -D "$PGDATA" -m fast -w stop
exec postgres -D "$PGDATA" -c unix_socket_directories=/var/run/postgresql "$@"
