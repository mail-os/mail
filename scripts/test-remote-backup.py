#!/usr/bin/env python3
"""Run the scripts that `mail backup create` and `restore` send to a server, locally."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

# Runs the command sent through SSM in a shell and reports how it ended.
AWS = r"""
import json, os, pathlib, shutil, subprocess, sys
args, store = sys.argv[1:], pathlib.Path(os.environ["FIXTURE"])
if args[:2] == ["ssm", "send-command"]:
    script, = json.loads(args[args.index("--parameters") + 1])["commands"]
    script = script.replace("/etc/mail", str(store / "etc")).replace("/opt/mail", str(store / "opt"))
    done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True)
    (store / "result.json").write_text(json.dumps({
        "StatusDetails": "Failed" if done.returncode else "Success",
        "StandardOutputContent": done.stdout, "StandardErrorContent": done.stderr}))
    print("fixture-command")
elif args[:2] == ["ssm", "get-command-invocation"]:
    print((store / "result.json").read_text())
elif args[:2] == ["s3", "cp"]:
    paths = [store / "s3" / part.split("/")[-1] if part.startswith("s3://") else part for part in args[2:4]]
    shutil.copy(*paths)
else:
    sys.exit("unexpected: " + " ".join(args))
"""
SYSTEMCTL = """#!/bin/sh
echo "$1" >> "$FIXTURE/systemctl.log"
[ "$1" = show ] && echo "$FIXTURE/data"
exit 0
"""


def verify(binary, root):
    tools, data, saved = root / "bin", root / "data", root / "s3"
    for path in (tools, saved, root / "etc", root / "opt", data / "mail/me@example.test/new"):
        path.mkdir(parents=True)
    (tools / "aws").write_text(f"#!{sys.executable}\n{AWS}")
    (tools / "systemctl").write_text(SYSTEMCTL)
    (tools / "chown").write_text("#!/bin/sh\nexit 0\n")
    (root / "opt/mail-server").write_text("#!/bin/sh\nexit 0\n")
    for path in (*tools.iterdir(), root / "opt/mail-server"):
        path.chmod(0o700)
    env = {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "FIXTURE": str(root)}
    message = data / "mail/me@example.test/new/1.eml"
    message.write_text("Subject: kept\n\nbody\n")
    (root / "etc/mail.env").write_text("SMTP_DB_PATH=accounts.db\n")

    def run(*args, failure=False):
        result = subprocess.run([binary, "backup", *args, "--instance-id", "i-fixture", "--bucket", "fixture"],
                                cwd=root, env=env, capture_output=True, text=True, timeout=60)
        output = result.stdout + result.stderr
        assert (result.returncode != 0) == failure, output
        return output

    def started():
        return (root / "systemctl.log").read_text().split()[-1] == "start"

    assert "no mail database" in run("create", failure=True)
    assert not list(saved.iterdir()), "Uploaded a backup without a database"

    with sqlite3.connect(data / "accounts.db") as db:
        db.execute("CREATE TABLE kept (value TEXT)")
        db.execute("INSERT INTO kept VALUES ('before')")
    db.close()
    run("create")
    archive, = saved.iterdir()
    identity = archive.name.removesuffix(".tar.gz")
    with tarfile.open(archive) as contents:
        with tarfile.open(fileobj=contents.extractfile(f"{identity}/mailboxes.tar.gz")) as mail:
            assert mail.extractfile("./me@example.test/new/1.eml").read() == message.read_bytes()
        assert f"{identity}/smtp.db" in contents.getnames()
    assert started(), "Left the mail service stopped"

    message.unlink()
    with sqlite3.connect(data / "accounts.db") as db:
        db.execute("UPDATE kept SET value='after'")
    db.close()
    run("restore", identity)
    assert message.read_text().startswith("Subject: kept")
    with sqlite3.connect(data / "accounts.db") as db:
        assert db.execute("SELECT value FROM kept").fetchone() == ("before",)
    db.close()

    # Mail that cannot be read makes the backup fail, and Mail still runs.
    if os.geteuid() != 0:
        archive.unlink()
        message.chmod(0)
        run("create", failure=True)
        message.chmod(0o600)
        assert not list(saved.iterdir()) and started()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="mail-remote-backup-") as sandbox:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(sandbox))
    print("Verified that remote backups hold the mail and databases, restore them, and fail when incomplete.")
