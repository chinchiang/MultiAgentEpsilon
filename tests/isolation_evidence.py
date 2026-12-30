"""AUTH 記錄的合格 isolation 證據測試資料，形狀與 isolation worker 實際輸出相同。

Valid isolation evidence for AUTH records, shaped like the isolation worker's real output."""

from security_harness.results import ISOLATION_CHECKS


def container(user, destinations):
    return {"network": "none", "readonly_root": True, "user": user, "image_id": "sha256:" + "a" * 64,
            "mount_destinations": destinations, "verified": list(ISOLATION_CHECKS)}


def clean_isolation(full_lock_sha256):
    return {**container("10001:10001", ["/candidate", "/run/epsilon-db", "/run/fixture.json"]),
            "database": container("70:70", ["/etc/epsilon-pg_hba.conf", "/var/run/postgresql"]),
            "oracle": "host oracle; bounded container HTTP bridge + independent database queries",
            "candidate_lock_sha256": full_lock_sha256, "runtime_lock_sha256": full_lock_sha256,
            "http_socket_namespace": "candidate container only", "bridge_attempts": 1}
