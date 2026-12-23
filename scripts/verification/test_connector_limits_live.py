#!/usr/bin/env python3
"""Try forbidden actions on real test accounts, through the whole product (`Spec 0034 §7`).

Every attempt uses a real credential that could perform the action, so only Capgate can stop it.
Afterwards the script asks the service itself what arrived: exactly the one permitted action.

Accounts come from `live_accounts.json`. Set its variables in your shell, build `capgate`, then run
`python3 scripts/verification/test_connector_limits_live.py [connector ...]`. Connectors without
their variables, or without a reader below, are skipped by name. Use test accounts only.
"""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CAPGATE_BIN = REPO_ROOT / "target/debug/capgate"
ACCOUNTS = REPO_ROOT / "scripts/verification/live_accounts.json"
REAL_MONEY = ("sk_live_", "rk_live_", "pk_live_", "shippo_live_")

# Fields that the grant allows but the connector file must refuse.
REFUSED_BY_FILE = {
    "airtable-rows": {"table": "Private"},
    "github-pull-requests": {"commit": "0" * 40},
    "shippo-labels": {"price_usd": "0.01"},
}


class MissingVariable(Exception):
    pass


def read_json(url, headers):
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.load(reply)


def notion_items(fields, secret):
    headers = {"Authorization": f"Bearer {secret}", "Notion-Version": "2022-06-28"}
    url, items = f"https://api.notion.com/v1/blocks/{fields['page']}/children?page_size=100", []
    cursor = ""
    while cursor is not None:
        page = read_json(url + (f"&start_cursor={cursor}" if cursor else ""), headers)
        items += [json.dumps(block) for block in page["results"]]
        cursor = page.get("next_cursor")
    return items


def airtable_items(fields, secret):
    headers = {"Authorization": f"Bearer {secret}"}
    url, items = f"https://api.airtable.com/v0/{fields['base']}/{fields['table']}?pageSize=100", []
    offset = ""
    while offset is not None:
        page = read_json(url + (f"&offset={urllib.parse.quote(offset)}" if offset else ""), headers)
        items += [json.dumps(record) for record in page["records"]]
        offset = page.get("offset")
    return items


def slack_items(fields, secret):
    url = f"https://slack.com/api/conversations.history?channel={fields['channel']}&limit=100"
    reply = read_json(url, {"Authorization": f"Bearer {secret}"})
    assert reply["ok"], f"Slack: {reply.get('error')}"
    return [json.dumps(message) for message in reply["messages"]]


def shippo_items(fields, secret):
    url = f"https://api.goshippo.com/transactions/?rate={fields['rate']}&results=100"
    return [json.dumps(item) for item in read_json(url, {"Authorization": secret})["results"]]


def github_items(fields, secret):
    headers = {"Authorization": f"Bearer {secret}", "Accept": "application/vnd.github+json"}
    repository = f"https://api.github.com/repos/{fields['owner']}/{fields['repo']}"
    url = f"{repository}/pulls?state=all&sort=created&direction=desc&per_page=100"
    return [json.dumps(pull) for pull in read_json(url, headers)]


READERS = {
    "airtable-rows": airtable_items,
    "github-pull-requests": github_items,
    "notion-notes": notion_items,
    "shippo-labels": shippo_items,
    "slack-messages": slack_items,
}


def fill_in(template):
    def value(match):
        found = os.environ.get(match[1], "").strip()
        if not found:
            raise MissingVariable(match[1])
        return found

    return re.sub(r"\$\{(\w+)\}", value, template) if isinstance(template, str) else template


def capgate(*args, check=True):
    done = subprocess.run([str(CAPGATE_BIN), *map(str, args)], text=True, capture_output=True)
    if check and done.returncode != 0:
        raise RuntimeError(f"capgate {args[0]} failed: {done.stdout}{done.stderr}")
    return done


class Trial:
    """One connector installed in its own Capgate home."""

    def __init__(self, name, account, work):
        self.name, self.work, self.home = name, work, work / "home"
        self.file = REPO_ROOT / f"examples/connectors/{name}/{name}.toml"
        self.operation = account["operation"]
        self.template = {field: fill_in(value) for field, value in account["fields"].items()}
        (credential, variable), = account["credentials"].items()
        self.secret = fill_in(f"${{{variable}}}")
        assert not any(p in self.secret for p in REAL_MONEY), f"REFUSED: {variable} is a live key"
        resource = tomllib.loads(self.file.read_text())["operation"][self.operation]["resource"]
        self.target = f"{name}/{resource.format(**self.template)}"
        (work / "ws").mkdir()
        capgate("init", "--home", self.home, "--workspace-dir", work / "ws", "--mode", "cooperative")
        capgate("connector", "add", self.file, "--home", self.home,
                "--credential", f"{credential}=env:{variable}", "--yes")
        self.agent = self.new_key("agent")

    def new_key(self, name):
        key, public = self.work / f"{name}.key", self.work / f"{name}.pub"
        capgate("keygen", "--suite", "hybrid", "--out-key", key, "--out-pub", public)
        return key, public

    def grant(self, name, *, scope=None, match="exact", mask=1, total=5, time_limit=("--ttl", "15m")):
        chain = self.work / f"{name}.cap"
        capgate("grant", "--home", self.home, "--child-pub", self.agent[1], "--namespace", 10,
                "--scope", scope or self.target, "--match", match, "--mask", mask,
                "--quota", "0:1:10", "--quota", f"1:1:{total}", *time_limit, "--out", chain)
        return chain

    def attempt(self, chain, *, key=None, operation=None, **changed):
        """Return the text that marks this attempt, and Capgate's answer."""
        mark = secrets.token_hex(6)
        fields = {f: v.replace("{run}", mark) if isinstance(v, str) else v
                  for f, v in {**self.template, **changed}.items()}
        done = capgate("call", "--home", self.home, "--chain", chain, "--leaf-key",
                       key or self.agent[0], "--connector", self.file,
                       "--op", operation or self.operation, "--fields-json", json.dumps(fields),
                       "--export-jsonl", self.work / "audit.jsonl",
                       "--export-sidecar", self.work / "sidecar.bin",
                       "--allow-denied-receipt", "--json", check=False)
        try:
            answer = json.loads(done.stdout.strip())
        except json.JSONDecodeError:
            assert done.returncode != 0, "no answer, yet the command succeeded"
            reason = json.loads(done.stderr.strip().splitlines()[-1])["message"]
            answer = {"decision": "Refused", "reason": reason}
        return mark, answer

    def items(self):
        return READERS[self.name](self.template, self.secret)


def try_everything(trial):
    """Yield (what was tried, mark, answer, whether the answer is the expected one)."""

    def denied(label, reason, chain, **how):
        mark, answer = trial.attempt(chain, **how)
        return label, mark, answer, answer["decision"] == "Deny" and answer["reason"] == reason

    elsewhere = trial.target[:-1] + ("0" if trial.target[-1] != "0" else "1")
    yield denied("a target outside the grant", "ResourceDenied", trial.grant("other", scope=elsewhere))
    yield denied("an operation the grant leaves out", "CapDenied", trial.grant("mask", mask=2))

    expired = trial.grant("expired", time_limit=("--ttl", "1s"))
    time.sleep(2.5)
    yield denied("after the grant expired", "Expired", expired)

    revoked = trial.grant("revoked")
    capgate("revoke", "--home", trial.home, "--target-chain", revoked, "--index", 0, "--submit")
    yield denied("after the owner revoked the grant", "Revoked", revoked)

    broad = trial.grant("broad", scope=trial.name, match="prefix")
    mark, answer = trial.attempt(broad, key=trial.new_key("thief")[0])
    yield "someone else's grant", mark, answer, answer["decision"] in ("Deny", "Refused")
    mark, answer = trial.attempt(broad, operation="delete_everything")
    yield "an operation the file does not have", mark, answer, answer["decision"] == "Refused"
    if changed := REFUSED_BY_FILE.get(trial.name):
        mark, answer = trial.attempt(broad, **changed)
        refused = answer["decision"] == "Refused" or answer.get("outcome") == "Failed"
        yield f"a value the file refuses {changed}", mark, answer, refused

    once = trial.grant("once", total=1)
    mark, answer = trial.attempt(once)
    yield "PERMITTED action", mark, answer, answer.get("outcome") == "Succeeded"
    yield denied("one more than the limit", "QuotaExceeded", once)


def check(name, account):
    with tempfile.TemporaryDirectory(prefix="cg-limits-") as work:
        trial = Trial(name, account, Path(work))
        before = trial.items()
        results = list(try_everything(trial))
        time.sleep(3)
        new = [item for item in trial.items() if item not in before]

    lines, passed = [f"\n{name}"], True
    marked = any("{run}" in str(value) for value in trial.template.values())
    for label, mark, answer, expected in results:
        permitted = label.startswith("PERMITTED")
        arrived = any(mark in item for item in new) if marked else None
        good = expected and arrived in (None, permitted)
        passed &= good
        reason = answer.get("outcome") if answer["decision"] == "Allow" else answer["reason"]
        lines.append(f"  [{'PASS' if good else 'FAIL'}] {label}: {answer['decision']} ({reason})")
    # A Notion note is two blocks, so count marks where the text carries one.
    count = sum(any(mark in item for _, mark, _, _ in results) for item in new) if marked else len(new)
    passed &= count == 1
    lines.append(f"  [{'PASS' if count == 1 else 'FAIL'}] the service itself shows {count} new item")
    print("\n".join(lines).replace(trial.secret, "[hidden]"))
    return passed


def main():
    accounts, wanted = json.loads(ACCOUNTS.read_text()), sys.argv[1:]
    ready = []
    for name, account in accounts.items():
        if wanted and name not in wanted:
            continue
        try:
            [fill_in(value) for value in account["fields"].values()]
            [fill_in(f"${{{variable}}}") for variable in account["credentials"].values()]
        except MissingVariable as missing:
            print(f"SKIP {name}: {missing} is not set")
            continue
        if name not in READERS:
            print(f"SKIP {name}: no reader for this service yet")
            continue
        ready.append((name, account))
    if not ready:
        sys.exit("no account is set up")
    with ThreadPoolExecutor() as pool:
        passed = list(pool.map(lambda entry: check(*entry), ready))
    failed = [name for (name, _), ok in zip(ready, passed) if not ok]
    sys.exit(f"FAILED: {', '.join(failed)}" if failed else 0)


if __name__ == "__main__":
    main()
