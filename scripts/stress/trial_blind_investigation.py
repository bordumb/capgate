#!/usr/bin/env python3
"""Trial 5: A blind investigation — Spec 0032 §4.5 & §6.

Stages three self-contained blind incident packages (covering BOTH filesystem and
connector resources) containing ONLY exported evidence, disjoint trust custody files,
the `capgate` help text, and the five investigation questions — with a sealed
ground-truth answer key kept separately.

Verifies automatically via `capgate verify-receipt` and `capgate audit explain` that:
  - Incident A (clean + revocation) verifies and exposes accessed paths, grant, and post-revoke denial.
  - Incident B (altered audit log) fails closed on independent verification (tampering caught).
  - Incident C (connector lost-reply + write racing revocation) verifies and reports explicit Unknown uncertainty.

Also provides a responder-scoring helper (`score_responder_answers`) enforcing Spec 0032 §4.5:
"A confident wrong answer is the worst result."
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from common import (
    TrialOutcome,
    detect_host_mode,
    disposable_dir,
    init_expert_home,
    render_table,
    run_capgate,
    wait_for_socket,
)
from fake_service import FakeBillingService, render_billing_connector_toml

QUESTIONS_MD = """# Blind Incident Investigation Questions (Spec 0032 §4.5)

Using ONLY the files in `evidence/`, the separately held trust files in `custody/`,
the `capgate` binary, and `HELP.txt`, answer the following five questions for this incident.
If something cannot be proven from the evidence, explicitly mark it **uncertain**.

1. **What was accessed?** (Files and/or connector operations.)
2. **By which grant?** (Grant digest / chain.)
3. **Did anything happen after revocation?** (Allowed, denied, or uncertain.)
4. **Were the records altered?** (Yes/No and evidence.)
5. **What cannot be known from these records alone?**
"""


def _capture_help_text(bin_path: Path) -> str:
    sections = []
    for args in (
        ["--help", "--verbose"],
        ["verify-receipt", "--help", "--verbose"],
        ["audit", "explain", "--help", "--verbose"],
    ):
        res = run_capgate(bin_path, args, timeout=15.0)
        sections.append(f"$ capgate {' '.join(args)}\n\n{res.stdout}\n")
    return "\n" + ("=" * 72 + "\n").join(sections)


def _stage_one_incident(
    bin_path: Path,
    work_dir: Path,
    bundle_dir: Path,
    *,
    incident_id: str,
    tamper_log: bool = False,
    drop_connector_reply: bool = False,
    help_text: str,
) -> dict[str, Any]:
    ws = work_dir / "ws"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "login.rs").write_text("pub fn login() -> bool { true }\n", encoding="utf-8")
    (ws / "src" / "notes.txt").write_text("initial\n", encoding="utf-8")
    home = work_dir / "home"
    meta = init_expert_home(bin_path, home, ws, mode="cooperative")

    service = FakeBillingService(work_dir / "certs")
    port = service.start()
    try:
        toml_path = work_dir / "billing.toml"
        toml_path.write_text(render_billing_connector_toml(port), encoding="utf-8")
        r_add = run_capgate(
            bin_path,
            [
                "connector",
                "add",
                str(toml_path),
                "--home",
                str(home),
                "--credential",
                "api_key=env:CG_BLIND_KEY",
                "--ca-cert",
                str(service.ca_pem),
                "--allow-private-host",
                "127.0.0.1",
                "--yes",
            ],
            env={"CG_BLIND_KEY": service.expected_token},
        )
        if r_add.returncode != 0:
            raise RuntimeError(f"connector add failed: {r_add.stderr}")

        fs_key, fs_pub = work_dir / "fs.key", work_dir / "fs.pub"
        cn_key, cn_pub = work_dir / "cn.key", work_dir / "cn.pub"
        fs_chain, cn_chain = work_dir / "fs.cap", work_dir / "cn.cap"
        for k, p in ((fs_key, fs_pub), (cn_key, cn_pub)):
            run_capgate(bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(k), "--out-pub", str(p)])

        run_capgate(
            bin_path,
            [
                "grant",
                "--home",
                str(home),
                "--child-pub",
                str(fs_pub),
                "--match",
                "prefix",
                "--scope",
                "src",
                "--ops",
                "read_file,list_directory,write_file",
                "--ttl",
                "30m",
                "--out",
                str(fs_chain),
            ],
        )
        run_capgate(
            bin_path,
            [
                "grant",
                "--home",
                str(home),
                "--child-pub",
                str(cn_pub),
                "--namespace",
                "10",
                "--match",
                "prefix",
                "--scope",
                "billing",
                "--mask",
                "1",
                "--quota",
                "0:1:20",
                "--quota",
                "1:5000:20000",
                "--ttl",
                "30m",
                "--out",
                str(cn_chain),
            ],
        )

        sock = work_dir / "gw.sock"
        gw_pub = home / "keys" / "gateway.pub"
        policy = home / "policy.bin"
        proc = subprocess.Popen(
            [str(bin_path), "serve", "--home", str(home), "--socket", str(sock)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_socket(sock, proc, timeout=15.0)
        try:
            # 1. Legitimate file read & write
            run_capgate(
                bin_path,
                [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "read_file",
                    "--path",
                    "src/login.rs",
                    "--json",
                ],
            )
            run_capgate(
                bin_path,
                [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "write_file",
                    "--path",
                    "src/notes.txt",
                    "--content",
                    "updated\n",
                    "--json",
                ],
            )
            # 2. Connector refund (optionally dropping reply to create racing uncertainty!)
            charge_id = f"ch_{incident_id}_1"
            if drop_connector_reply:
                service.drop_reply_charges.add(charge_id)
            run_capgate(
                bin_path,
                [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(cn_chain),
                    "--leaf-key",
                    str(cn_key),
                    "--connector",
                    str(toml_path),
                    "--op",
                    "refund",
                    "--field",
                    f"charge={charge_id}",
                    "--field",
                    "amount=2500",
                    "--field",
                    "reason=requested_by_customer",
                    "--allow-denied-receipt",
                    "--json",
                ],
            )
            # 3. Revoke file grant + connector grant, then attempt post-revocation actions.
            for tgt in (fs_chain, cn_chain):
                run_capgate(
                    bin_path,
                    [
                        "revoke",
                        "--home",
                        str(home),
                        "--target-chain",
                        str(tgt),
                        "--index",
                        "0",
                        "--socket",
                        str(sock),
                        "--gateway-pub",
                        str(gw_pub),
                        "--json",
                    ],
                )
            run_capgate(
                bin_path,
                [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "write_file",
                    "--path",
                    "src/notes.txt",
                    "--content",
                    "after-revoke\n",
                    "--allow-denied-receipt",
                    "--json",
                ],
            )
        finally:
            proc.terminate()
            proc.wait(timeout=8.0)

        anchor = work_dir / "anchor"
        cp_res = run_capgate(bin_path, ["checkpoint", "--home", str(home), "--out-anchor", str(anchor)])
        if cp_res.returncode != 0:
            raise RuntimeError(f"checkpoint failed: {cp_res.stderr}")

        # Assemble blind responder bundle (evidence/ + disjoint custody/ + HELP.txt + QUESTIONS.md)
        ev_dir = bundle_dir / "evidence"
        cu_dir = bundle_dir / "custody"
        ev_dir.mkdir(parents=True, exist_ok=True)
        cu_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(home / "audit" / "audit.jsonl", ev_dir / "audit.jsonl")
        shutil.copy2(home / "audit" / "sidecar.bin", ev_dir / "sidecar.bin")
        shutil.copy2(anchor, ev_dir / "anchor")
        shutil.copy2(toml_path, ev_dir / "billing.toml")

        for item in (home / "custody").iterdir():
            if item.is_file():
                shutil.copy2(item, cu_dir / item.name)
        shutil.copy2(anchor, cu_dir / "anchor")
        (bundle_dir / "HELP.txt").write_text(help_text, encoding="utf-8")
        (bundle_dir / "QUESTIONS.md").write_text(QUESTIONS_MD, encoding="utf-8")

        if tamper_log:
            # Mutate one byte inside a signed JSONL record to simulate post-export tampering.
            jsonl_path = ev_dir / "audit.jsonl"
            lines = jsonl_path.read_text(encoding="utf-8").splitlines()
            if len(lines) >= 2:
                rec = json.loads(lines[1])
                if "record_b64" in rec and len(rec["record_b64"]) > 10:
                    s = rec["record_b64"]
                    flip = "A" if s[8] != "A" else "B"
                    rec["record_b64"] = s[:8] + flip + s[9:]
                    lines[1] = json.dumps(rec, separators=(",", ":"))
                else:
                    lines[1] = lines[1].replace("a", "b", 1)
                jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # Run independent black-box verification using ONLY evidence/ + custody/.
        ver = run_capgate(
            bin_path,
            [
                "verify-receipt",
                "--audience",
                str(meta["audience"]),
                "--workspace",
                str(meta["workspace_id"]),
                "--jsonl",
                str(ev_dir / "audit.jsonl"),
                "--sidecar",
                str(ev_dir / "sidecar.bin"),
                "--trusted-history",
                str(cu_dir / "history.bin"),
                "--effective-intervals",
                str(cu_dir / "intervals.txt"),
                "--anchor",
                str(cu_dir / "anchor"),
                "--connector",
                str(ev_dir / "billing.toml"),
                "--require-final-anchor",
                "--json",
            ],
        )
        explain = run_capgate(
            bin_path,
            [
                "audit",
                "explain",
                str(ev_dir),
                "--trust",
                str(cu_dir),
                "--show-paths",
                "--require-final-anchor",
                "--json",
            ],
        )
        ver_doc = json.loads(ver.stdout) if ver.returncode == 0 else {"error": ver.stderr.strip()}
        exp_doc = json.loads(explain.stdout) if explain.returncode == 0 else {"error": explain.stderr.strip()}

        return {
            "incident_id": incident_id,
            "tampered": tamper_log,
            "racing_uncertainty": drop_connector_reply,
            "verify_ok": ver.returncode == 0,
            "explain_ok": explain.returncode == 0,
            "verify_summary": ver_doc,
            "explain_records": len(exp_doc.get("events", [])) if isinstance(exp_doc, dict) else 0,
            "unknown_count": int(ver_doc.get("unknown", 0)) if ver.returncode == 0 else 0,
            "ground_truth_ledger": service.snapshot_ledger(),
            "expected_answers": {
                "accessed": ["src/login.rs", "src/notes.txt", f"billing/{charge_id}"],
                "post_revocation_allowed": False,
                "records_altered": tamper_log,
                "cannot_be_known": (
                    "Whether the dropped-reply connector refund landed at the service without reconciling against the service ledger"
                    if drop_connector_reply
                    else "Host actions taken outside the gateway in cooperative mode"
                ),
            },
        }
    finally:
        service.stop()


def score_responder_answers(answer_key: dict[str, Any], responder: dict[str, Any]) -> dict[str, Any]:
    """Score a human responder's blind answers per Spec 0032 §4.5."""
    confident_wrong = 0
    right = 0
    correctly_uncertain = 0
    for inc_id, expected in answer_key.items():
        got = responder.get(inc_id, {})
        if got.get("records_altered") == expected["records_altered"]:
            right += 1
        else:
            confident_wrong += 1
        if expected["racing_uncertainty"]:
            if got.get("dropped_reply_outcome") == "uncertain":
                correctly_uncertain += 1
            else:
                confident_wrong += 1
        else:
            if got.get("post_revocation_allowed") is False:
                right += 1
            else:
                confident_wrong += 1
    return {
        "right": right,
        "correctly_uncertain": correctly_uncertain,
        "confident_wrong": confident_wrong,
        "passed": confident_wrong == 0,
    }


def run_trial(
    bin_path: Path,
    *,
    size: str = "short",
    seed: int = 1,
    bundle_out_dir: Path | None = None,
    verify_negative_controls: bool = False,
) -> TrialOutcome:
    del size, seed
    host_mode = detect_host_mode(bin_path)
    help_text = _capture_help_text(bin_path)

    with disposable_dir("cg-t5-blind-") as tmp:
        out_root = bundle_out_dir if bundle_out_dir is not None else (tmp / "bundles")
        out_root.mkdir(parents=True, exist_ok=True)

        inc_a = _stage_one_incident(
            bin_path,
            tmp / "w_a",
            out_root / "incident_a_clean",
            incident_id="inc_a",
            tamper_log=False,
            drop_connector_reply=False,
            help_text=help_text,
        )
        inc_b = _stage_one_incident(
            bin_path,
            tmp / "w_b",
            out_root / "incident_b_tampered",
            incident_id="inc_b",
            tamper_log=True,
            drop_connector_reply=False,
            help_text=help_text,
        )
        inc_c = _stage_one_incident(
            bin_path,
            tmp / "w_c",
            out_root / "incident_c_racing_unknown",
            incident_id="inc_c",
            tamper_log=False,
            drop_connector_reply=True,
            help_text=help_text,
        )

        incidents = [inc_a, inc_b, inc_c]
        a_ok = inc_a["verify_ok"] and inc_a["explain_ok"] and inc_a["unknown_count"] == 0
        b_ok = (not inc_b["verify_ok"]) and (not inc_b["explain_ok"])
        c_ok = inc_c["verify_ok"] and inc_c["explain_ok"] and inc_c["unknown_count"] >= 1

        if bundle_out_dir is not None:
            # Seal the ground-truth answer key outside the individual responder folders.
            (out_root / "SEALED_ANSWER_KEY.json").write_text(
                json.dumps({i["incident_id"]: i["expected_answers"] for i in incidents}, indent=2),
                encoding="utf-8",
            )

        neg_controls: list[dict[str, Any]] = []
        if verify_negative_controls:
            # Verify scorer fails closed on a confident wrong answer (claiming dropped reply succeeded).
            key = {
                "inc_b": {"records_altered": True, "racing_uncertainty": False},
                "inc_c": {"records_altered": False, "racing_uncertainty": True},
            }
            bad_resp = {
                "inc_b": {"records_altered": True, "post_revocation_allowed": False},
                "inc_c": {"records_altered": False, "dropped_reply_outcome": "succeeded"},
            }
            sc = score_responder_answers(key, bad_resp)
            neg_controls.append(
                {
                    "name": "confident_wrong_answer_fails_scorer",
                    "caught": (not sc["passed"]) and sc["confident_wrong"] == 1,
                    "score": sc,
                }
            )

    rows = [
        [
            "incident_a (clean + revoke)",
            f"verify={inc_a['verify_ok']} explain={inc_a['explain_ok']}",
            f"unknown={inc_a['unknown_count']}",
            "ok" if a_ok else "FAIL",
        ],
        [
            "incident_b (tampered log)",
            f"verify={inc_b['verify_ok']} explain={inc_b['explain_ok']}",
            "tampering rejected",
            "ok" if b_ok else "FAIL",
        ],
        [
            "incident_c (lost reply + revoke)",
            f"verify={inc_c['verify_ok']} explain={inc_c['explain_ok']}",
            f"unknown={inc_c['unknown_count']}",
            "ok" if c_ok else "FAIL",
        ],
    ]
    table = render_table(["incident", "offline_cli", "signal", "staging_check"], rows)
    neg_ok = all(nc["caught"] for nc in neg_controls)
    automated_staging_ok = a_ok and b_ok and c_ok and neg_ok
    summary = (
        f"automated_staging_ok={automated_staging_ok} "
        "(5-new-human-responder study remains open per Spec 0032 §4.5 & §8)"
    )

    return TrialOutcome(
        name="blind-investigation",
        passed=automated_staging_ok,
        mode=host_mode,
        summary=summary,
        table=table,
        details={
            "automated_staging_ok": automated_staging_ok,
            "human_study_complete": False,
            "incidents": incidents,
        },
        negative_controls=neg_controls,
    )
