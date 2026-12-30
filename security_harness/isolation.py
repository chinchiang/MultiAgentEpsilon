"""候選與資料庫皆為無網路容器，oracle 與證據留在 host。只傳入合成資料庫憑證及唯讀 socket 目錄；Linux 容器隔離不代表抵抗 host kernel 漏洞。

Networkless candidate and DB containers; oracle and evidence stay on the host.

Only synthetic DB credentials and a read-only DB socket directory cross the boundary.
This is Linux container isolation, not protection against host-kernel exploits.
"""
import hashlib
import json
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg

from .authorization import evaluate
from .fixture_database import CANDIDATE_ROLE as CANDIDATE_ROLE, FixtureDatabase, connect
from .inputs import input_files
from .supervision import valid_run_id
from .container_http import BoundedClient, docker_environment
from .processes import DeadlineExceeded, docker_command
from .results import DATABASE_TMPFS, DATABASE_USER, digest_file, read_regular

ROOT = Path(__file__).resolve().parents[1]
PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")


def docker(*args, check=True, timeout=45):
    env = docker_environment()
    return subprocess.run(docker_command(*args),
                          capture_output=True, text=True, check=check, timeout=timeout, env=env)


MEMORY_BYTES = 512 * 1024 * 1024
PIDS_LIMIT = 128
NOFILE_LIMIT = 4096


def run_flags(name, run_id, verb):
    # 不從網路拉映像；本機缺映像時失敗而非在評估期間下載。 / Never pull: a missing local image fails instead of downloading mid-evaluation.
    # 評估用 create：先核對實際組態再 start，候選程式在核對前不會執行。 / Evaluation uses create, so candidate code
    # cannot run before the applied configuration is verified.
    if verb not in ("run", "create"):
        raise ValueError("invalid docker verb")
    flags = [verb, *(["--detach"] if verb == "run" else []), "--pull=never", "--name", name, "--label", "epsilon.isolated=true",
             "--label", "epsilon.run=" + run_id,
             "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
             "--ipc=private", "--cgroupns=private",
             "--cpus=1", f"--memory={MEMORY_BYTES}", f"--memory-swap={MEMORY_BYTES}",
             f"--pids-limit={PIDS_LIMIT}", f"--ulimit=nofile={NOFILE_LIMIT}:{NOFILE_LIMIT}", "--log-driver=none"]
    for variable in PROXY_NAMES:
        flags.extend(("--env", variable + "="))
    return flags


class IsolationMismatch(RuntimeError):
    """Docker 實際套用的隔離設定與要求不符；保留不符的檢查名稱供證據記錄。

Docker applied isolation that differs from what was requested; keeps the failed check names for the evidence."""

    def __init__(self, failed):
        super().__init__("isolation configuration mismatch: " + ",".join(failed))
        self.failed = list(failed)


def verify_container(data, *, user, image_id=None, image_ref=None, mounts=None, tmpfs=None):
    """容器啟動前核對 Docker 實際套用的隔離設定，任一不符即拒絕。

Verify the isolation Docker actually applied before the container starts; any mismatch refuses.
mounts lists (type, source, destination, writable); tmpfs maps destination to options."""
    host, config = data["HostConfig"], data["Config"]
    applied_mounts = sorted((m["Type"], m["Source"], m["Destination"], m["RW"]) for m in data["Mounts"])
    ulimits = {u["Name"]: (u["Soft"], u["Hard"]) for u in host.get("Ulimits") or []}
    checks = {
        "network": host["NetworkMode"] == "none",
        "readonly_root": host["ReadonlyRootfs"] is True,
        "privileged": host["Privileged"] is False,
        "cap_drop": host["CapDrop"] == ["ALL"] and not host.get("CapAdd"),
        "no_new_privileges": host["SecurityOpt"] == ["no-new-privileges"],
        "memory": host["Memory"] == MEMORY_BYTES and host["MemorySwap"] == MEMORY_BYTES,
        "pids": host["PidsLimit"] == PIDS_LIMIT,
        "cpus": host["NanoCpus"] == 1_000_000_000,
        "nofile": ulimits == {"nofile": (NOFILE_LIMIT, NOFILE_LIMIT)},
        "user": config["User"] == user,
        "image": (image_id is None or data["Image"] == image_id) and (image_ref is None or config["Image"] == image_ref),
        "not_started": data["State"]["Status"] == "created",
        "namespaces": (host["PidMode"], host["IpcMode"], host["UsernsMode"], host["CgroupnsMode"]) == ("", "private", "", "private"),
        "devices": not host.get("Devices"),
        "runtime": host.get("Runtime") == "runc",
        "mounts": mounts is None or applied_mounts == sorted(mounts),
        "tmpfs": tmpfs is None or (host.get("Tmpfs") or {}) == tmpfs,
    }
    failed = sorted(k for k, ok in checks.items() if not ok)
    if failed:
        raise IsolationMismatch(failed)
    return {"network": host["NetworkMode"], "readonly_root": host["ReadonlyRootfs"], "user": config["User"],
            "image_id": data["Image"], "mount_destinations": sorted(m["Destination"] for m in data["Mounts"]),
            "verified": sorted(checks)}


# 一輪評估的橋接期限（正常約 10 秒）。有 worker 預算時，期限另以預算扣除保留時間為上限，重跑也只在剩餘預算足夠再跑
# 同樣長的一輪時才進行；超過預算則由外層逾時阻擋。 / Bridge deadline of one evaluation (normally about 10 seconds).
# Under a worker budget the deadline is also capped at the budget minus a reserve, and the repeat runs only when the
# remaining budget covers another attempt as long as the first; anything longer is blocked by the outer timeout.
EVALUATION_SECONDS = 45
# 預算中保留給 worker 啟動與容器移除的秒數，讓橋接期限先於外層逾時觸發。 / Seconds of the budget reserved for worker
# start-up and container removal, so the bridge deadline fires before the outer timeout.
BUDGET_RESERVE_SECONDS = 10
CLEANUP_ATTEMPTS = 8
CLEANUP_INTERVAL = 0.5
# 連續兩次空清單之間的等待；被終止的 docker CLI 送出的建立請求仍可能在 daemon 端完成。 / The wait between two
# empty listings: a create request sent by a terminated docker CLI can still complete in the daemon.
CLEANUP_SETTLE = 1.0
CLEANUP_QUIET = 2


def cleanup_run(run_id, attempts=CLEANUP_ATTEMPTS):
    """移除這次執行的容器，直到相隔 CLEANUP_SETTLE 秒連續兩次列出空清單；被終止的 docker CLI 可能在第一次清理後才建立容器。

Remove this run's containers until two listings CLEANUP_SETTLE seconds apart are both
    empty: a docker CLI that was being killed can still create a container after the first sweep."""
    if not valid_run_id(run_id):
        raise ValueError("invalid isolation run ID")
    quiet = 0
    for attempt in range(attempts):
        # 清理不是安全測試期限；daemon 較慢時應等待，不能遺留容器。 / Cleanup is not a security deadline: a slow daemon must delay it, not leak containers.
        ids = docker("ps", "-aq", "--filter", "label=epsilon.isolated=true", "--filter", "label=epsilon.run=" + run_id, timeout=30).stdout.split()
        if ids:
            quiet = 0
            docker("rm", "--force", *ids, timeout=30)
        else:
            quiet += 1
            if quiet >= CLEANUP_QUIET:
                return
        if attempt + 1 < attempts:
            time.sleep(CLEANUP_INTERVAL if ids else CLEANUP_SETTLE)
    raise RuntimeError("isolated containers remain after cleanup")


# 每 0.05 秒查一次，最多 100 次（約 5 秒）。 / One query every 0.05 seconds, at most 100 times (about 5 seconds).
SESSION_END_ROUNDS = 100


def stop_candidate(kill, dsn, schema, connect=connect, rounds=SESSION_END_ROUNDS, pause=0.05):
    """終止候選程序後，結束它留在資料庫端的連線，並回報當時是否還有敘述在執行。只終止程序並不夠：PostgreSQL 不會察覺
    用戶端已死，執行中的敘述照樣跑完並提交。

After killing the candidate process, end the sessions it left in the database and report whether a statement was
    still running. Killing the process alone is not enough: PostgreSQL does not notice the dead client, so a
    running statement still completes and commits."""
    kill()
    busy = False
    with connect(dsn, schema) as conn:
        for _ in range(rounds):
            sessions = conn.execute("SELECT pid, state, pg_terminate_backend(pid) AS ended FROM pg_stat_activity "
                                    "WHERE usename = %s", (CANDIDATE_ROLE,)).fetchall()
            # 每輪結束交易，下一輪才讀得到新的連線狀態。 / End the transaction so the next round reads fresh session state.
            conn.commit()
            if not sessions:
                return busy
            busy = busy or any(row["state"] != "idle" for row in sessions)
            time.sleep(pause)
    raise RuntimeError("candidate database sessions did not end")


def run_isolated(candidate: Path, variant="fixed", run_id=None, budget=None) -> dict:
    """評估一次；只有橋接請求超過期限時，清理後以新的容器與 schema 整輪重跑一次。budget 是 worker 外層逾時前可用的秒數：
    有預算時，橋接期限不超過預算扣除保留時間，且剩餘預算不足以再跑同樣長的一輪時不重跑，直接回報逾時。

Evaluate once. Only when a bridge request runs past its deadline is the whole evaluation repeated once, after
    cleanup, in new containers on a new schema. A single request is never retried: after a timeout the request may
    still take effect inside the container. Failed cases, other errors and cleanup failures are never retried.
    budget is the number of seconds before the worker's outer timeout: under a budget the bridge deadline never passes
    the budget minus the reserve, and when the remaining budget cannot cover another attempt as long as the first,
    the deadline is reported instead of repeating."""
    if budget is not None and (type(budget) not in (int, float) or not budget > BUDGET_RESERVE_SECONDS):
        raise ValueError("invalid isolation budget")
    limit = None if budget is None else time.monotonic() + budget - BUDGET_RESERVE_SECONDS
    for attempt in (1, 2):
        started = time.monotonic()
        try:
            result = _run_once(candidate, variant, run_id, limit)
        except DeadlineExceeded:
            now = time.monotonic()
            if attempt == 2 or (limit is not None and limit - now < now - started):
                raise
            continue
        result["isolation"]["bridge_attempts"] = attempt
        return result


def _run_once(candidate: Path, variant, run_id, limit=None) -> dict:
    if variant not in ("fixed", "vulnerable"):
        raise ValueError("invalid fixture variant")
    runtime = json.loads((ROOT / ".state/runtime-image.json").read_text())
    tools = json.loads((ROOT / "security/tools.lock.json").read_text())
    if runtime.get("base_image") != tools["python_runtime"]["image"]:
        raise ValueError("trusted runtime base image is stale; rebuild it")
    for path, key in (("requirements.lock", "lock_sha256"), ("security/runtime/server.py", "server_sha256"),
                      ("scripts/build_runtime.py", "builder_sha256"), ("requirements-build.lock", "build_lock_sha256"),
                      ("security/runtime/request.py", "request_sha256")):
        if hashlib.sha256((ROOT / path).read_bytes()).hexdigest() != runtime[key]:
            raise ValueError("trusted runtime is stale; rebuild it")
    candidate_lock = digest_file(candidate / "requirements.lock")
    if candidate_lock != runtime["lock_sha256"]:
        raise ValueError("candidate lock differs from tested runtime")
    # 列舉實際來源子樹，避免保留名稱藏入 payload。 / Enumerate the actual source subtree, so reserved names cannot hide payloads.
    source = candidate / "fixture_app"
    if source.is_symlink():
        raise ValueError("candidate source is a symlink")
    run_id = run_id or secrets.token_hex(16)
    if not valid_run_id(run_id):
        raise ValueError("invalid isolation run ID")
    paths = [p for p in input_files(candidate) if p.is_relative_to(source)]
    if not paths or any(p.suffix != ".py" for p in paths) or sum(p.stat().st_size for p in paths) > 1024 * 1024:
        raise ValueError("pilot candidate must contain bounded Python source only")
    names = ["epsilon-isolated-" + secrets.token_hex(8) + suffix for suffix in ("-db", "-app")]
    with tempfile.TemporaryDirectory(prefix="epsilon-iso-") as directory:
        work = Path(directory)
        # 只有 Docker daemon（root）需要進入；其他本機使用者不可替換 socket。 / Only the root Docker daemon enters;
        # other local users cannot plant a socket in the world-writable DB directory.
        work.chmod(0o700)
        (work / "db").mkdir(mode=0o777)
        (work / "db").chmod(0o777)
        (work / "candidate/fixture_app").mkdir(parents=True)
        for path in paths:
            target = work / "candidate/fixture_app" / path.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read_regular(path, 1024 * 1024))
            target.chmod(0o444)
        for path in [work / "candidate", *list((work / "candidate").rglob("*"))]:
            if path.is_dir():
                path.chmod(0o755)
        password = secrets.token_hex(24)
        env_file = work / "postgres.env"
        env_file.write_text(f"POSTGRES_USER=epsilon\nPOSTGRES_DB=epsilon_fixture\nPOSTGRES_PASSWORD={password}\nPOSTGRES_INITDB_ARGS=--auth-local=scram-sha-256\nPGHOST=/run/epsilon-db\n")
        env_file.chmod(0o600)
        hba = work / "pg_hba.conf"
        hba.write_text("local all all scram-sha-256\n")
        hba.chmod(0o444)
        dsn = f"postgresql://epsilon:{password}@/epsilon_fixture?host={work / 'db'}"
        cleanup_errors = []
        try:
            db_image = json.loads((ROOT / "security/tools.lock.json").read_text())["postgres"]["image"]
            db_tmpfs = {"/var/lib/postgresql/data": f"{DATABASE_TMPFS},size=256m", "/tmp": f"{DATABASE_TMPFS},size=16m"}
            docker(*run_flags(names[0], run_id, "create"), "--user", DATABASE_USER, "--env-file", str(env_file),
                   "--mount", f"type=bind,src={work / 'db'},dst=/var/run/postgresql",
                   "--mount", f"type=bind,src={hba},dst=/etc/epsilon-pg_hba.conf,readonly",
                   *[a for path, options in db_tmpfs.items() for a in ("--tmpfs", f"{path}:{options}")], db_image,
                   "-c", "hba_file=/etc/epsilon-pg_hba.conf", "-c", "listen_addresses=")
            db_isolation = verify_container(json.loads(docker("inspect", names[0]).stdout)[0], user=DATABASE_USER,
                                            image_ref=db_image, tmpfs=db_tmpfs,
                                            mounts=[("bind", str(work / "db"), "/var/run/postgresql", True),
                                                    ("bind", str(hba), "/etc/epsilon-pg_hba.conf", False)])
            docker("start", names[0])
            for _ in range(80):
                try:
                    if docker("exec", names[0], "cat", "/proc/1/comm", check=False).stdout.strip() != "postgres":
                        time.sleep(0.25)
                        continue
                    with psycopg.connect(dsn, connect_timeout=1):
                        break
                except psycopg.Error:
                    time.sleep(0.25)
            else:
                raise RuntimeError("isolated database unavailable")
            db = FixtureDatabase.create(dsn, connect=connect)
            schema = db.schema
            app_password = db.provision_candidate_role()
            settings = work / "fixture.json"
            fixture = {"dsn": f"postgresql://epsilon_app:{app_password}@/epsilon_fixture?host=/run/epsilon-db",
                       "schema": schema}
            # 只有內建缺陷自我測試才注入 variant；真實候選以正式呼叫方式啟動，不能依 variant 藏後門。 /
            # Only the seeded-defect self-test injects a variant; a real candidate starts exactly as it would in production,
            # so it cannot keep a backdoor behind the variant argument.
            if variant == "vulnerable":
                fixture["variant"] = variant
            settings.write_text(json.dumps(fixture))
            settings.chmod(0o444)
            app_tmpfs = {"/tmp": "rw,uid=10001,gid=10001,size=16m"}
            docker(*run_flags(names[1], run_id, "create"), "--user", "10001:10001", "--tmpfs", "/tmp:" + app_tmpfs["/tmp"],
                   "--mount", f"type=bind,src={work / 'candidate'},dst=/candidate,readonly",
                   "--mount", f"type=bind,src={work / 'db'},dst=/run/epsilon-db,readonly",
                   "--mount", f"type=bind,src={settings},dst=/run/fixture.json,readonly", runtime["image_id"])
            # 先核對實際組態再啟動，候選的匯入期程式碼不會在錯誤設定下執行。 / Verify the applied configuration
            # before start, so candidate import-time code never runs under a wrong configuration.
            app_isolation = verify_container(json.loads(docker("inspect", names[1]).stdout)[0], user="10001:10001",
                                             image_id=runtime["image_id"], tmpfs=app_tmpfs,
                                             mounts=[("bind", str(work / "candidate"), "/candidate", False),
                                                     ("bind", str(work / "db"), "/run/epsilon-db", False),
                                                     ("bind", str(settings), "/run/fixture.json", False)])
            docker("start", names[1])
            client = BoundedClient(names[1])
            health_deadline = time.monotonic() + 20
            while time.monotonic() < health_deadline:
                try:
                    health = client.get("/health")
                    if health.status_code == 200 and health.json().get("fixture_id") == schema and health.json().get("ready"):
                        break
                except (RuntimeError, ValueError, TimeoutError, AttributeError, BrokenPipeError):
                    # 非物件 JSON 或提早關閉的管線也只是尚未就緒。 / Non-object JSON or an early-closed pipe means not ready yet.
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("isolated HTTP service unavailable")
            # 靜置後、最終快照前終止候選（SIGKILL）並結束它在資料庫端的連線，最終比對之後不會再有候選寫入。 / Kill the
            # candidate after the settle period and end its database sessions before the final snapshot, so no
            # candidate write can follow the last comparison.
            client.deadline = time.monotonic() + EVALUATION_SECONDS
            if limit is not None:
                # 建置已用掉的時間不能讓評估越過外層逾時；期限已過時，第一個請求即回報逾時。 / Time spent on setup
                # cannot push the evaluation past the outer timeout; a passed limit fails the first request on time.
                client.deadline = min(client.deadline, limit)
            cases = evaluate(client, db,
                             stop=lambda: stop_candidate(lambda: docker("kill", names[1]), dsn, schema))
            evidence = {**app_isolation,
                        "database": db_isolation,
                        "oracle": "host oracle; bounded container HTTP bridge + independent database queries",
                        "candidate_lock_sha256": candidate_lock,
                        "runtime_lock_sha256": runtime["lock_sha256"],
                        "http_socket_namespace": "candidate container only"}
            return {"cases": cases, "isolation": evidence}
        finally:
            for name in reversed(names):
                # 單一容器逾時不能跳過另一個容器的移除。 / One container's timeout must not skip removing the other.
                try:
                    removed = docker("rm", "--force", name, check=False)
                    if removed.returncode and docker("inspect", name, check=False).returncode == 0:
                        cleanup_errors.append(name)
                except subprocess.TimeoutExpired:
                    cleanup_errors.append(name)
            if cleanup_errors:
                raise RuntimeError("isolated resource cleanup failed")
