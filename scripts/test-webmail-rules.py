#!/usr/bin/env python3
"""Verify inbox rules through the HTTPS API, SMTP delivery, and IMAP."""

import argparse
from pathlib import Path
import runpy
import tempfile
from urllib.parse import urlencode


fixtures = runpy.run_path(str(Path(__file__).with_name("test-hosted-limits.py")))
Fixture, expect_smtp, external = fixtures["Fixture"], fixtures["expect_smtp"], fixtures["EXTERNAL"]


def run(binary):
    with tempfile.TemporaryDirectory(prefix="mail-rules-") as directory:
        test = Fixture(binary, Path(directory), staging=True)

        def api(session, route, payload=None, method=None, status=200):
            result, body = test.api(session, route, payload, method)
            assert result == status, (route, result, status, body)
            return body

        def messages(session, folder="INBOX"):
            return api(session, "messages?" + urlencode({"folder": folder}))["items"]

        def find(session, folder, subject):
            item, = [item for item in messages(session, folder) if item["subject"] == subject]
            return item

        with test.daemon():
            owner, sender, neighbor, screened = [test.provision(name) for name in ("owner", "billing", "neighbor", "screened")]
            a, b, c = map(test.login, (owner, neighbor, screened))
            for session in (a, b):
                api(session, "sender-review", {"setting": "disable"}, "PUT")
            api(c, "sender-review", {"setting": "enable"}, "PUT")
            assert api(a, "rules") == {"revision": 0, "rules": []}
            api({"Origin": test.webmail}, "rules", status=401)
            api(a, "rules", {"revision": 0, "rules": [{"name": "Everything", "markRead": True}]}, "PUT", 400)
            api(a, "rules", {"revision": 0, "rules": [{"name": "No action", "subject": "match"}]}, "PUT", 400)
            expect_smtp(test.deliver(owner, identity=sender, subject="Historical invoice"), 250)

            rules = [
                {"name": "Paused rule", "enabled": False, "subject": "invoice", "destination": "receipts"},
                {"name": "File invoices", "sender": sender.upper(), "recipient": owner, "subject": "invoice",
                 "destination": "archive", "markRead": True, "flag": True},
                {"name": "File verified external mail", "sender": external, "destination": "archive"},
                {"name": "Mark other invoices", "subject": "invoice", "markRead": True},
            ]
            proposed = {"revision": 0, "rules": rules}
            api({**a, "Origin": "https://unrelated.example.test"}, "rules", proposed, "PUT", 403)
            saved = api(a, "rules", proposed, "PUT")
            assert saved["revision"] == 1 and saved == api(a, "rules")
            api(a, "rules", proposed, "PUT", 412)
            assert api(b, "rules") == {"revision": 0, "rules": []}
            assert not find(a, "INBOX", "Historical invoice")["flags"]["seen"]
            api(c, "rules", {"revision": 0, "rules": [rules[-1]]}, "PUT")

            expect_smtp(test.deliver([owner, neighbor], identity=sender, subject="Monthly INVOICE"), 250)
            filed = find(a, "Archive", "Monthly INVOICE")
            assert filed["flags"]["seen"] and filed["flags"]["flagged"]
            assert not any(item["subject"] == "Monthly INVOICE" for item in messages(a))
            assert not find(b, "INBOX", "Monthly INVOICE")["flags"]["seen"]
            assert api(a, "messages/ref/" + filed["reference"])["placement"]["reason"] == "mail_rule"
            with test.imap(owner) as imap:
                assert imap.select("Archive", readonly=True)[0] == "OK"
                status, results = imap.uid("SEARCH", "SEEN", "FLAGGED", "SUBJECT", '"Monthly INVOICE"')
                assert status == "OK" and len(results[0].split()) == 1, (status, results)

            expect_smtp(test.deliver(owner, subject="Other invoice"), 250)
            copy = find(a, "INBOX", "Other invoice")
            assert copy["flags"]["seen"] and not copy["flags"]["flagged"]
            assert not any(item["subject"] == "Other invoice" for item in messages(a, "Archive"))
            assert any(path.name.endswith(":2,S") for path in (Path(directory) / "mail" / owner / "cur").iterdir())

            expect_smtp(test.deliver(owner, identity=sender, subject="=?UTF-8?Q?Encoded_invoice?="), 250)
            assert find(a, "Archive", "Encoded invoice")["flags"]["seen"]

            expect_smtp(test.deliver(screened, subject="Screened invoice"), 250)
            assert not messages(c)
            assert api(c, "sender-review/status")["pending"] == 1

        with test.daemon():
            a = test.login(owner)
            assert api(a, "rules") == saved
            reordered = api(a, "rules", {"revision": 1, "rules": [rules[-1], rules[1]]}, "PUT")
            assert reordered["revision"] == 2
            expect_smtp(test.deliver(owner, identity=sender, subject="Reordered invoice"), 250)
            assert find(a, "INBOX", "Reordered invoice")["flags"]["seen"]
            assert api(a, "rules", {"revision": 2, "rules": []}, "PUT") == {"revision": 3, "rules": []}
            expect_smtp(test.deliver(owner, identity=sender, subject="Future invoice"), 250)
            assert not find(a, "INBOX", "Future invoice")["flags"]["seen"]
    print("Mailbox rules passed through webmail, SMTP, and IMAP.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda value: Path(value).resolve())
    run(parser.parse_args().binary)
