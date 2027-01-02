#!/usr/bin/env python3
"""僅管理有本工具標籤的暫用 PostgreSQL 容器與本機橋接網路。連接埠只發布到 127.0.0.1 供本機測試連線；這個橋接網路
不是 Docker 的 internal 網路，容器仍可對外連線（internal 網路會讓發布的連接埠失效）。隔離評估另用無網路的容器。

Own only a labeled disposable PostgreSQL container and local bridge network. The port is published to 127.0.0.1
only, for local tests. The bridge is not a Docker internal network, so the container keeps outbound access (an
internal network would disable the published port); the isolated evaluation uses network-less containers instead."""
import argparse
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from security_harness.runtime_images import runtime_images
from security_harness.results import DATABASE_TMPFS, DATABASE_USER, write_json
from security_harness.processes import docker_command, docker_environment

STATE = ROOT / ".state/db.json"
NAME = "epsilon-fixture-db"
NETWORK = "epsilon-fixture-internal"
LABEL = "epsilon.fixture=synthetic-only"


def docker(*args, check=True):
    return subprocess.run(docker_command(*args), check=check, capture_output=True, text=True, timeout=90,
                          env=docker_environment())


def owned():
    current = docker("inspect", NAME, check=False)
    if current.returncode:
        return None
    data = json.loads(current.stdout)[0]
    if data.get("Config", {}).get("Labels", {}).get("epsilon.fixture") != "synthetic-only":
        raise RuntimeError("container name belongs to another workload")
    return data


def ready(identifier):
    for _ in range(60):
        check = docker("exec", identifier, "pg_isready", "-U", "epsilon", "-d", "epsilon_fixture", check=False)
        if check.returncode == 0:
            try:
                with socket.create_connection(("127.0.0.1", 55432), timeout=1):
                    return
            except OSError:
                pass
        time.sleep(0.5)
    raise RuntimeError("PostgreSQL readiness deadline exceeded")


def start_verified_database(runtime, current):
    """只啟動或重用清冊已核對的容器。 / Start or reuse only the container checked against the inventory."""
    if current["Image"] != runtime["database_image_id"]:
        raise RuntimeError("database image differs from verified build")
    if not current["State"]["Running"]:
        docker("start", current["Id"])


def record_ready(runtime, identifier):
    ready(identifier)
    current = owned()
    expected = [{"HostIp": "127.0.0.1", "HostPort": "55432"}]
    if (not current or current["Id"] != identifier or current["Image"] != runtime["database_image_id"]
            or not current["State"]["Running"] or current["NetworkSettings"]["Ports"].get("5432/tcp") != expected):
        raise RuntimeError("database identity or port changed during startup")
    write_json(ROOT / "artifacts" / runtime["build_id"] / "database-start.json",
               {"build_report_sha256": runtime["build_report_sha256"], "image_id": runtime["database_image_id"]})


def start():
    runtime = runtime_images(ROOT)
    image = runtime["database_image_id"]
    current = owned()
    if current:
        if not STATE.exists():
            raise RuntimeError("owned container has no connection state; stop it before rebuilding")
        start_verified_database(runtime, current)
        record_ready(runtime, current["Id"])
        print("PostgreSQL fixture already ready")
        return
    network = docker("network", "inspect", NETWORK, check=False)
    if network.returncode:
        docker("network", "create", "--label", LABEL, NETWORK)
    else:
        info = json.loads(network.stdout)[0]
        if info.get("Labels", {}).get("epsilon.fixture") != "synthetic-only":
            raise RuntimeError("network is not the owned fixture network")
    password = secrets.token_hex(24)
    STATE.parent.mkdir(mode=0o700, exist_ok=True)
    env_file = STATE.parent / "postgres.env"
    fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"POSTGRES_USER=epsilon\nPOSTGRES_DB=epsilon_fixture\nPOSTGRES_PASSWORD={password}\n")
    created = None
    try:
        identifier = docker(
            "create", "--pull=never", "--name", NAME, "--label", LABEL,
            "--network", NETWORK, "--publish", "127.0.0.1:55432:5432",
            "--user", DATABASE_USER, "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--cpus=1", "--memory=512m", "--pids-limit=128",
            "--tmpfs", f"/var/lib/postgresql/data:{DATABASE_TMPFS},size=256m",
            "--tmpfs", f"/var/run/postgresql:{DATABASE_TMPFS}",
            "--tmpfs", f"/tmp:{DATABASE_TMPFS}", "--env-file", str(env_file), image).stdout.strip()
        if not re.fullmatch("[0-9a-f]{64}", identifier):
            raise RuntimeError("invalid created database ID")
        created = identifier
        data = json.loads(docker("inspect", identifier).stdout)[0]
        if data["Id"] != identifier or data["State"]["Running"]:
            raise RuntimeError("unexpected database container state")
        start_verified_database(runtime, data)
        fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"dsn": f"postgresql://epsilon:{password}@127.0.0.1:55432/epsilon_fixture"}, f)
        record_ready(runtime, identifier)
    except BaseException:
        if created:
            docker("rm", "--force", created)
            STATE.unlink(missing_ok=True)
        raise
    finally:
        env_file.unlink(missing_ok=True)
    print("PostgreSQL fixture ready on loopback port 55432; synthetic data only")


def stop():
    if owned():
        docker("rm", "--force", NAME)
    # 除非擁有權與隔離仍符合預期，否則不移除網路。 / Do not remove networks unless ownership and isolation are still as expected.
    current = docker("network", "inspect", NETWORK, check=False)
    if current.returncode == 0:
        info = json.loads(current.stdout)[0]
        if info.get("Labels", {}).get("epsilon.fixture") == "synthetic-only" and not info.get("Containers"):
            docker("network", "rm", NETWORK)
    STATE.unlink(missing_ok=True)
    print("Owned fixture stopped and disposable data removed")


# 退出碼：0 成功、2 參數錯誤（argparse）、3 基礎設施錯誤。 / Exit codes: 0 success, 2 usage (argparse),
# 3 infrastructure failure.
INFRASTRUCTURE_ERROR = 3


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "stop", "status"],
                        help="啟動、停止或查詢本機合成資料庫 / start, stop or query the local synthetic database")
    args = parser.parse_args(argv)
    try:
        if args.action == "start":
            start()
        elif args.action == "stop":
            stop()
        else:
            container = owned()
            print("running" if container and container["State"]["Running"] else "stopped")
    except Exception as exc:
        print(f"Fixture operation failed ({type(exc).__name__}); no credentials printed")
        return INFRASTRUCTURE_ERROR
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
