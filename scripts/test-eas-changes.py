#!/usr/bin/env python3
"""Exercise what a phone sends back over ActiveSync: read and flag marks,
deletions, whole messages and attachments."""

import argparse
import base64
from pathlib import Path
import re
import runpy
import tempfile


SCRIPTS = Path(__file__).resolve().parent
hosted = runpy.run_path(str(SCRIPTS / "test-hosted-limits.py"))
state = runpy.run_path(str(SCRIPTS / "test-eas-sync-state.py"))
Fixture = hosted["Fixture"]
EXTERNAL = hosted["EXTERNAL"]
element = state["element"]
END = b"\x01"
WBXML = b"\x03\x01\x6a\x00"
AIRSYNC, EMAIL, BASE, OPERATIONS = b"\x00\x00", b"\x00\x02", b"\x00\x11", b"\x00\x14"
PDF = b"%PDF-1.4\n\x00\xff attachment bytes"


def preference(kind, size=None):
    limit = element(0x07, size) if size is not None else b""
    return BASE + b"\x45" + element(0x06, kind) + limit + END + AIRSYNC


def sync(test, mailbox, key, folder="1", *, commands=b"", options=b"", before=b""):
    body = (WBXML + b"\x45\x5c\x4f" + element(0x0b, key) + element(0x12, folder) + before
            + (b"\x57" + options + END if options else b"")
            + (b"\x56" + commands + END if commands else b"") + END * 3)
    status, _, data = test.eas(mailbox, body, command="Sync", device="Phone")
    assert status == 200, (status, data[:200])
    collection = re.search(rb"\x4b\x03([^\x00]*)\x00\x01\x4e\x03([0-9]+)\x00\x01", data)
    assert collection and collection[2] == b"1", data[:300]
    return collection[1].decode(), data


def ids(data, command):
    return [item.decode() for item in re.findall(bytes([command]) + rb"\x4d\x03([^\x00]+)\x00\x01", data)]


def mark(item, *, read=None, flag=None):
    data = element(0x15, read) if read is not None else b""
    if flag is not None:
        data += b"\x7a" + element(0x3b, flag) + END if flag else b"\x3a"
    return b"\x48" + element(0x0d, item) + b"\x5d" + EMAIL + data + END + AIRSYNC + END


def remove(item):
    return b"\x49" + element(0x0d, item) + END


def files(test, mailbox, folder=None):
    root = Path(test.directory) / "mail" / mailbox
    root = root / folder if folder else root
    return sorted(path.name for part in ("new", "cur", ".") for path in (root / part).glob("*") if path.is_file())


def deliver(test, mailbox, raw):
    with test.smtp() as client:
        assert client.mail(EXTERNAL)[0] == 250
        assert client.rcpt(mailbox)[0] == 250
        assert client.data(raw)[0] == 250


def rich(mailbox):
    return (f"From: =?utf-8?Q?Zo=C3=AB?= <{EXTERNAL}>\r\nTo: {mailbox}\r\nCc: cc@example.test\r\n"
            "Subject: =?utf-8?B?" + base64.b64encode("Café résumé".encode()).decode() + "?=\r\n"
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=mixed\r\n\r\n"
            "--mixed\r\nContent-Type: multipart/alternative; boundary=alt\r\n\r\n"
            "--alt\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
            "Plain caf=C3=A9 text\r\n"
            "--alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Rich <b>text</b></p>\r\n--alt--\r\n"
            "--mixed\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"plan.pdf\"\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n" + base64.b64encode(PDF).decode() + "\r\n--mixed--\r\n").encode()


def operations(test, mailbox, fetch):
    body = WBXML + OPERATIONS + b"\x45\x46" + fetch + END * 2
    status, _, data = test.eas(mailbox, body, command="ItemOperations", device="Phone")
    assert status == 200 and data.startswith(WBXML + OPERATIONS + b"\x45\x4d\x031\x00\x01\x4e"), (status, data[:200])
    return data


def content(test, mailbox):
    deliver(test, mailbox, rich(mailbox))
    key, _ = sync(test, mailbox, 0)
    first, data = sync(test, mailbox, key)
    item, = ids(data, 0x47)
    assert "Café résumé".encode() in data and "Zoë".encode() in data and b"=?utf-8?" not in data, data
    assert "Plain café text".encode() in data and b"--alt" not in data and b"<p>" not in data, data
    assert b"plan.pdf" in data and b"JVBER" not in data, data
    reference = re.search(rb"\x51\x03(1:[^\x00]+)\x00\x01", data)[1].decode()

    # An unchanged folder answers without sending the message again.
    assert ids(sync(test, mailbox, first)[1], 0x47) == []

    key, _ = sync(test, mailbox, 0)
    latest, data = sync(test, mailbox, key, options=preference(1, 10) + preference(2, 7))
    assert b"\x46\x032\x00\x01" in data and b"\x4d\x031\x00\x01\x4b\x03<p>Rich\x00" in data, data

    whole = operations(test, mailbox, AIRSYNC + element(0x12, "1") + element(0x0d, item) + OPERATIONS
                       + b"\x48" + AIRSYNC + element(0x22, 2) + BASE + b"\x45" + element(0x06, 4) + END + OPERATIONS + END)
    assert b"\x46\x034\x00\x01" in whole and b"--alt--" in whole, whole[:300]
    attachment = operations(test, mailbox, BASE + element(0x11, reference) + OPERATIONS)
    assert b"application/pdf" in attachment and base64.b64encode(PDF) in attachment, attachment
    missing = operations(test, mailbox, BASE + element(0x11, reference[:-1] + "9") + OPERATIONS)
    assert b"\x46\x4d\x0315\x00\x01" in missing, missing
    gone = operations(test, mailbox, AIRSYNC + element(0x12, "1") + element(0x0d, "1:999:" + "0" * 32) + OPERATIONS)
    assert b"\x46\x4d\x036\x00\x01" in gone, gone
    return latest, item


def marks(test, mailbox, key, item):
    key, data = sync(test, mailbox, key, commands=mark(item, read=1, flag=2))
    assert ids(data, 0x48) == [] and b"\x46" not in data, data
    name, = files(test, mailbox)
    assert set(name.split(":2,")[1]) == {"S", "F"}, name

    # Nothing is sent back, and another device's change still arrives as marks.
    key, data = sync(test, mailbox, key, commands=mark(item, read=0, flag=0))
    name, = files(test, mailbox)
    assert name.split(":2,")[1] == "" and ids(data, 0x48) == [], (name, data)
    path, = (path for path in (Path(test.directory) / "mail" / mailbox).rglob(name))
    path.rename(path.with_name(name + "S"))
    key, data = sync(test, mailbox, key)
    assert ids(data, 0x48) == [item] and b"\x55\x031\x00\x01" in data and b"Plain" not in data, data

    # One change that cannot be made is answered alone; the rest still happen.
    unknown = "1:999:" + "0" * 32
    deliver(test, mailbox, b"From: a@sender.example.test\r\nSubject: Arrived meanwhile\r\n\r\nHello\r\n")
    key, data = sync(test, mailbox, key, commands=mark(unknown, read=1) + mark(item, read=0))
    assert re.search(rb"\x46\x48\x4d\x03" + unknown.encode() + rb"\x00\x01\x4e\x038\x00\x01\x01\x01", data), data
    assert b"Arrived meanwhile" in data, data
    assert any(name.endswith(":2,") for name in files(test, mailbox))
    return key, ids(data, 0x47)[0]


def deletions(test, mailbox, key, item, other):
    key, data = sync(test, mailbox, key, commands=remove(item))
    assert ids(data, 0x49) == [] and len(files(test, mailbox)) == 1 and len(files(test, mailbox, "Trash")) == 1, data
    key, _ = sync(test, mailbox, key, commands=remove(item))
    trash_key, _ = sync(test, mailbox, 0, "4")
    trash_key, data = sync(test, mailbox, trash_key, "4")
    moved, = ids(data, 0x47)
    sync(test, mailbox, trash_key, "4", commands=remove(moved))
    assert files(test, mailbox, "Trash") == []
    sync(test, mailbox, key, commands=remove(other), before=element(0x1e, 0))
    assert files(test, mailbox) == [] and files(test, mailbox, "Trash") == []


def agenda(test, mailbox):
    client, path, _, card = state["fixtures"](test, mailbox, "Phone")
    for folder, address in (("5", path), ("6", card)):
        key, _ = sync(test, mailbox, 0, folder)
        key, data = sync(test, mailbox, key, folder)
        item, = ids(data, 0x47)
        # Edits are refused one by one and the server's version is sent again.
        key, data = sync(test, mailbox, key, folder, commands=b"\x48" + element(0x0d, item) + b"\x1d" + END)
        assert b"\x4e\x036\x00\x01" in data and ids(data, 0x48).count(item) == 2, data
        key, data = sync(test, mailbox, key, folder, commands=remove(item))
        assert b"\x46" not in data, data
        assert client.request("GET", address)[0] == 404


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mail-eas-changes-", dir="/tmp") as directory:
        test = Fixture(args.binary.resolve(), Path(directory), staging=True)
        with test.daemon():
            mailbox = test.provision("phone")
            key, item = content(test, mailbox)
            print("Verified decoded headers and text, HTML and MIME choices, and attachment downloads.")
            key, other = marks(test, mailbox, key, item)
            print("Verified read and flag changes in both directions beside a change that cannot be made.")
            deletions(test, mailbox, key, item, other)
            agenda(test, mailbox)
            print("Verified deletions of mail, events and contacts.")


if __name__ == "__main__":
    main()
