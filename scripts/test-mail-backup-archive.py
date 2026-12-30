#!/usr/bin/env python3
"""Check what mail-backup.sh saves, and what it does when mail moves meanwhile."""

from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile

SCRIPT = Path(__file__).with_name("mail-backup.sh")
# Fails like GNU tar does, as often as the file named by TAR_FAILURES says.
TAR = """#!/usr/bin/env bash
case " $* " in *" -czf "*) ;; *) exec "$REAL_TAR" "$@" ;; esac
left=$(cat "$TAR_FAILURES")
if [ "$left" -gt 0 ]; then
  echo $((left - 1)) > "$TAR_FAILURES"
  echo "tar: mail/me@example.test/new/1.eml: $TAR_MESSAGE" >&2
  exit 1
fi
exec "$REAL_TAR" "$@"
"""


def database(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE place (name TEXT)")
        db.execute("INSERT INTO place VALUES (?)", (str(path),))
        db.commit()


def verify(root):
    live, elsewhere, tools, archives = (root / name for name in ("live", "elsewhere", "bin", "archives"))
    message = live / "mail/me@example.test/new/1.eml"
    message.parent.mkdir(parents=True)
    message.write_text("Subject: kept\n\nbody\n")
    tools.mkdir()
    for name, text in (("tar", TAR), ("mail-server", "#!/bin/sh\nexit 0\n")):
        (tools / name).write_text(text)
        (tools / name).chmod(0o700)
    config, failures = root / "mail.env", root / "failures"
    config.write_text("SMTP_HOSTNAME=mail.example.test\n")

    def run(fail=0, message="file changed as we read it"):
        shutil.rmtree(archives, ignore_errors=True)
        failures.write_text(str(fail))
        env = dict(os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}", REAL_TAR=shutil.which("tar"),
                   TAR_FAILURES=str(failures), TAR_MESSAGE=message, MAIL_DIR=str(live), BACKUP_DIR=str(archives),
                   MAIL_BACKUP_BIN=str(tools / "mail-server"), MAIL_BACKUP_ENV_FILE=str(config), MAIL_BACKUP_RETRY_DELAY="0")
        result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
        saved = list(archives.glob("mail-backup-*.tgz"))
        assert bool(saved) == (result.returncode == 0), result.stderr
        assert not list(archives.glob("*.partial")) and not list(archives.glob(".mail-backup-*")), "Left files behind"
        return result, saved

    def saved_place(archive, name):
        with tarfile.open(archive) as contents:
            assert contents.extractfile("mail/me@example.test/new/1.eml").read() == message.read_bytes()
            (root / "copy.db").write_bytes(contents.extractfile(name).read())
        with closing(sqlite3.connect(root / "copy.db")) as db:
            return db.execute("SELECT name FROM place").fetchone()[0]

    result, _ = run()
    assert result.returncode != 0 and "no mail database" in result.stderr, result.stderr

    database(live / "smtp.db")
    result, saved = run()
    assert result.returncode == 0 and "no calendar database" in result.stderr, result.stderr
    assert saved_place(saved[0], "smtp.db") == str(live / "smtp.db")

    # A configured location wins over a stale file in the default place.
    database(elsewhere / "accounts.db")
    database(live / "dav/calendars.db")
    config.write_text(f'SMTP_DB_PATH="{elsewhere}/accounts.db"\nCALDAV_DB_PATH=./dav/calendars.db\n')
    result, saved = run(fail=2)
    assert result.returncode == 0 and result.stderr.count("reading it again") == 2, result.stderr
    assert saved_place(saved[0], "smtp.db") == str(elsewhere / "accounts.db")
    assert saved_place(saved[0], "caldav.db") == str(live / "dav/calendars.db")

    result, _ = run(fail=9)
    assert result.returncode != 0 and result.stderr.count("reading it again") == 4, result.stderr
    result, _ = run(fail=1, message="Cannot open: Permission denied")
    assert result.returncode != 0 and "Permission denied" in result.stderr, result.stderr
    assert "reading it again" not in result.stderr


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="mail-backup-archive-") as sandbox:
        verify(Path(sandbox))
    print("Verified configured database paths, a missing database, moving mail, and real archive errors.")
