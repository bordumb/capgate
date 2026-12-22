#!/usr/bin/env python3
"""Check the standalone CPGE relation and its laws, never the executable theorem."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from cases import ROOT, SOURCE, fixed

SPECS = SOURCE.parent / "specs"
PROOFS = SOURCE.parent / "proofs"

FIXED_CASES = list(fixed())
CASE_INDEX = {c.name: idx for idx, c in enumerate(FIXED_CASES)}

# Mutate terms only. The same positive proof must become a type error at the
# named assertion. A parser, resource, import or tool failure is never a kill.
MUTATIONS = (
    ("Model", "decoder", "prefix xs 65", "prefix xs 66", "reply0"),
    ("Model", "containment", "+ 4 + n)) 47", "+ 4 + n)) 46", "reply0"),
    ("Model", "successor", "eqb proposed (suc prior)", "eqb proposed prior", "reply0"),
    ("Model", "latch", "0, 0, 1 ] (zeros 8)", "0, 0, 0 ] (zeros 8)", "reply1"),
    ("Model", "binding", "slice xs 1456 64", "slice xs 1520 64", "reply0"),
    (
        "Model",
        "v2 carve-out parent exclude coverage",
        "|| not (none_contain xs c_ex c_cnt p_slot)",
        "|| true",
        f"reply{CASE_INDEX['v2-dropped-parent-exclude']}",
    ),
    (
        "Model",
        "v2 quota checked addition overflow",
        "leb (q_used xs hop s + req_cost xs s) (q_total xs hop s)",
        "leb (req_cost xs s) (q_total xs hop s)",
        f"reply{CASE_INDEX['v2-quota-overflow']}",
    ),
    (
        "Model",
        "v2 rejection precedence resource vs quota",
        "(cond enclosed (cond budgeted 0 10) 7)",
        "(cond budgeted (cond enclosed 0 7) 10)",
        f"reply{CASE_INDEX['v2-resource-before-quota']}",
    ),
    (
        "Model",
        "v2 intake payload bound 6224",
        "(cond (eqb (byte h 6) 6 && eqb n 6224) 6224 0)",
        "(cond (eqb (byte h 6) 6 && eqb n 1584) 1584 0)",
        "v2_intake_room",
    ),
    (
        "Model",
        "utf8 surrogate upper bound 0x9F",
        "(cond (eqb u 4) (cond (leb 128 c && leb c 159) 1 8)",
        "(cond (eqb u 4) (cond (leb 128 c && leb c 191) 1 8)",
        "utf8_reject_surrogate",
    ),
    ("Trace", "trace", "eqb fd 1", "eqb fd 0", "pending_write"),
    (
        "Codec",
        "response origin",
        "equal xs (M.reply (drop 12 request))",
        "equal xs xs",
        "wrong_origin",
    ),
    ("Codec", "request octets", "framed request &&", "true &&", "no_wide_origin"),
    (
        "Laws",
        "revocation flag offset",
        "byte (acknowledged xs) 28",
        "byte (acknowledged xs) 29",
        "latched",
    ),
    (
        "Laws",
        "v2 denial state_seq preservation offset",
        "slice (denied_v2 xs why) 20 9",
        "slice (denied_v2 xs why) 21 9",
        "denial_preserves_v2",
    ),
    (
        "Loops",
        "dot run collapse",
        "some (min 3 (suc state))",
        "some (min 2 (suc state))",
        "state_step_concrete",
    ),
    (
        "Loops",
        "copy destination index",
        "set (M.overwrite orig dst ys src i) (dst + i)",
        "set (M.overwrite orig dst ys src i) dst",
        "overwrite_step",
    ),
    (
        "Stage2Model",
        "Stage 2 span offset",
        "span_out off blen (off + blen) slen",
        "span_out off blen (off + blen + 1) slen",
        "spans_zero_gap_zero_overlap",
    ),
    (
        "Stage2Model",
        "Stage 2 signer_kid propagation",
        "current ∷ emit_signers child rest",
        "current ∷ emit_signers current rest",
        "signer_chain_linkage",
    ),
    (
        "Stage2Model",
        "Stage 2 SHA-384 zero-tail padding",
        "take 48 d48 ++ zeros 16",
        "take 48 d48 ++ (1 ∷ zeros 15)",
        "sha384_slot_tail_zero",
    ),
    (
        "Stage2Model",
        "Stage 2 decision forwarding",
        "stage2_decision inner_req_env = reply (drop 12 inner_req_env)",
        "stage2_decision inner_req_env = zeros 140",
        "stage2_decision_equiv",
    ),
    (
        "Stage2Model",
        "Stage 2 end-of-submission cursor check",
        "&& eqb (so + sl) total_len",
        "&& eqb (so + sl + 1) total_len",
        "spans_cover_submission_exact_ok",
    ),
    (
        "Stage2Trace",
        "Stage 2 CPGE kind = 4 header guard",
        "&& eqb (byte h 6) 4 &&",
        "&& eqb (byte h 6) 5 &&",
        "s2_kind4_header",
    ),
)

V2_ALLOW_IDX = CASE_INDEX["v2-allow-fs"]

TRACE_CHECKS = f"""
abbrev empty : Phase
empty = reading []

pending_read : pending empty (read 0 12) ≡ true
pending_read = refl

wrong_input : pending empty (read 1 12) ≡ false
wrong_input = refl

pending_write : pending (writing response0) (write 1 140 response0) ≡ true
pending_write = refl

wrong_output : pending (writing response0) (write 2 140 response0) ≡ false
wrong_output = refl

no_early_write : pending empty (write 1 140 response0) ≡ false
no_early_write = refl

abbrev header : Phase
header = advance empty (read 0 12) (ok 12 (take 12 exchange1))

abbrev short : Phase
short = advance header (read 0 160) (ok 1 (take 1 request1))

abbrev received : Phase
received = advance short (read 0 159) (ok 159 (drop 1 request1))

abbrev sending : Phase
sending = advance received (read 0 1) (ok 0 [])

abbrev sent : Phase
sent = advance sending (write 1 140 response1) (ok 3 [])

abbrev tail : Bytes
tail = drop 3 response1

abbrev v2_header : Phase
v2_header = advance empty (read 0 12) (ok 12 (take 12 exchange{V2_ALLOW_IDX}))

v2_intake_room : pending v2_header (read 0 6224) ≡ true
v2_intake_room = refl

abbrev v2_received : Phase
v2_received = advance v2_header (read 0 6224) (ok 6224 request{V2_ALLOW_IDX})

v2_eof_probe : pending v2_received (read 0 1) ≡ true
v2_eof_probe = refl

v2_trailing : advance v2_received (read 0 1) (ok 1 [ 0 ]) ≡ failed
v2_trailing = refl

retry : advance short (read 0 159) interrupted ≡ short
retry = refl

eof : sending ≡ writing response1
eof = refl

truncated : advance short (read 0 159) (ok 0 []) ≡ failed
truncated = refl

trailing : advance received (read 0 1) (ok 1 [ 0 ]) ≡ failed
trailing = refl

modified : pending sending (write 1 140 response0) ≡ false
modified = refl

transport_error : advance sent (write 1 137 tail) error ≡ failed
transport_error = refl

no_progress : advance sent (write 1 137 tail) (ok 0 []) ≡ failed
no_progress = refl

incomplete : exits 0 sent ≡ false
incomplete = refl

complete : exits 0 (advance sent (write 1 137 tail) (ok 137 [])) ≡ true
complete = refl

-- Stage 2 (kind = 4 -> kind = 5) protocol monitor witnesses.
abbrev s2_empty : Phase2
s2_empty = reading2 []

abbrev s2_hdr_ok : Bytes
s2_hdr_ok = [ 67, 80, 71, 69, 1, 0, 4, 0, 16, 0, 0, 0 ]

abbrev s2_hdr_bad_kind : Bytes
s2_hdr_bad_kind = [ 67, 80, 71, 69, 1, 0, 1, 0, 16, 0, 0, 0 ]

abbrev s2_body16 : Bytes
s2_body16 = [ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 ]

abbrev s2_reply_ok : Bytes
s2_reply_ok = [ 67, 80, 71, 69, 1, 0, 5, 0, 4, 0, 0, 0, 2, 0, 1, 1 ]

s2_pending_read : pending2 s2_empty (read 0 12) ≡ true
s2_pending_read = refl

s2_wrong_fd : pending2 s2_empty (read 1 12) ≡ false
s2_wrong_fd = refl

abbrev s2_after_hdr : Phase2
s2_after_hdr = advance2 s2_empty (read 0 12) (ok 12 s2_hdr_ok)

s2_kind4_header : pending2 s2_after_hdr (read 0 16) ≡ true
s2_kind4_header = refl

s2_bad_kind_rejected : advance2 s2_empty (read 0 12) (ok 12 s2_hdr_bad_kind) ≡ failed2
s2_bad_kind_rejected = refl

abbrev s2_short : Phase2
s2_short = advance2 s2_after_hdr (read 0 16) (ok 4 (take 4 s2_body16))

s2_eintr_retry : advance2 s2_short (read 0 12) interrupted ≡ s2_short
s2_eintr_retry = refl

abbrev s2_received : Phase2
s2_received = advance2 s2_short (read 0 12) (ok 12 (drop 4 s2_body16))

s2_eof_probe : pending2 s2_received (read 0 1) ≡ true
s2_eof_probe = refl

s2_trailing_rejected : advance2 s2_received (read 0 1) (ok 1 [ 0 ]) ≡ failed2
s2_trailing_rejected = refl

abbrev s2_awaiting : Phase2
s2_awaiting = advance2 s2_received (read 0 1) (ok 0 [])

s2_malformed_exit1 : exits2 1 s2_awaiting ≡ true
s2_malformed_exit1 = refl

s2_write_variable_reply : pending2 s2_awaiting (write 1 16 s2_reply_ok) ≡ true
s2_write_variable_reply = refl

abbrev s2_partial_write : Phase2
s2_partial_write = advance2 s2_awaiting (write 1 16 s2_reply_ok) (ok 6 [])

s2_write_complete : exits2 0 (advance2 s2_partial_write (write 1 10 (drop 6 s2_reply_ok)) (ok 10 [])) ≡ true
s2_write_complete = refl
"""


def literal(data):
    return " ++\n    ".join(
        "[ " + ", ".join(map(str, data[i : i + 100])) + " ]"
        for i in range(0, len(data), 100)
    )


def witnesses():
    yield """use Rattle.capgate_core.crate.proofs.Codec as C
from Rattle.capgate_core.specs.Model use Bytes, path, reply
from Rattle.capgate_core.specs.Stage2Trace use
    Phase2, advance2, exits2, failed2, pending2, reading2
from Rattle.capgate_core.specs.Trace use
    Phase, advance, error, exits, failed, interrupted, ok, pending, read, reading, write, writing
from native.List use drop, take
from std.Bool use false, true
from std.List use [], ◌++◌, ◌∷◌
from std.Option use none
from std.Path use refl, ◌≡◌
"""
    for i, case in enumerate(FIXED_CASES):
        yield f"-- {case.name}"
        yield f"abbrev exchange{i} : Bytes\nexchange{i} = {literal(case.request)}"
        yield f"abbrev request{i} : Bytes\nrequest{i} = drop 12 exchange{i}"
        yield f"abbrev response{i} : Bytes\nresponse{i} = {literal(case.expected)}"
        yield f"reply{i} : reply request{i} ≡ response{i}\nreply{i} = refl"
        yield f"bound{i} : C.canonical (C.decision_for exchange{i}) response{i} ≡ true\nbound{i} = refl"
    v2_res_idx = CASE_INDEX["v2-allow-resource-domain"]
    yield f"""action_frame : C.canonical C.action exchange0 ≡ true
action_frame = refl

action_v2_fs_frame : C.canonical C.action_v2 exchange{V2_ALLOW_IDX} ≡ true
action_v2_fs_frame = refl

action_v2_resource_frame : C.canonical C.action_v2 exchange{v2_res_idx} ≡ true
action_v2_resource_frame = refl

revoke_frame : C.canonical C.revoke exchange1 ≡ true
revoke_frame = refl

bad_reserved : C.canonical C.action exchange2 ≡ false
bad_reserved = refl

wrong_origin : C.canonical (C.decision_for exchange1) response0 ≡ false
wrong_origin = refl

no_trailing : C.canonical C.revoke (exchange1 ++ [ 0 ]) ≡ false
no_trailing = refl

-- First octet of the second digest. The payload checks accept the
-- surrounding fields and the reply only echoes the first digest.
abbrev out_of_range : Bytes
out_of_range = take 108 exchange1 ++ [ 256 ] ++ drop 109 exchange1

unchanged_payload_check : C.valid C.revoke out_of_range ≡ true
unchanged_payload_check = refl

no_wide_input : C.canonical C.revoke out_of_range ≡ false
no_wide_input = refl

no_wide_decode : C.decode C.revoke out_of_range ≡ none
no_wide_decode = refl

no_wide_origin : C.decode (C.decision_for out_of_range) response1 ≡ none
no_wide_origin = refl

-- Wide printable-ASCII & RFC 3629 UTF-8 path grammar witnesses (Spec 0036).
utf8_accept_space_punct : path 0 0 [ 83, 111, 117, 114, 99, 101, 115, 47, 76, 97, 117, 110, 99, 104, 32, 91, 105, 100, 93, 64, 43 ] ≡ true
utf8_accept_space_punct = refl

utf8_accept_multibyte : path 0 0 [ 100, 111, 99, 115, 47, 99, 97, 102, 195, 169, 45, 230, 151, 165, 240, 159, 154, 128 ] ≡ true
utf8_accept_multibyte = refl

utf8_reject_overlong : path 0 0 [ 115, 114, 99, 47, 192, 175 ] ≡ false
utf8_reject_overlong = refl

utf8_reject_surrogate : path 0 0 [ 115, 114, 99, 47, 237, 160, 128 ] ≡ false
utf8_reject_surrogate = refl

utf8_reject_above_max : path 0 0 [ 115, 114, 99, 47, 244, 144, 128, 128 ] ≡ false
utf8_reject_above_max = refl

utf8_reject_truncated_slash : path 0 0 [ 115, 114, 99, 47, 195, 47, 97 ] ≡ false
utf8_reject_truncated_slash = refl

utf8_reject_control : path 0 0 [ 115, 114, 99, 47, 31 ] ≡ false
utf8_reject_control = refl
"""
    yield TRACE_CHECKS


def assemble(work):
    # Disposable mount for the independent relation only. No Rattle-generated
    # contracts, executable claim or dependency-closure attestation is implied.
    shutil.copytree(ROOT.parent / "rattle/antt/lib", work / "std")
    src = work / "src"
    src.mkdir()
    project = {
        "name": "CpgeChecks",
        "mounts": {
            "Rattle.capgate_core.specs": ".",
            "Rattle.capgate_core.crate.proofs": ".",
            "std": "std",
            "native": "std/native",
        },
        "native-extensions": ["nat"],
    }
    (work / "antt-project.json").write_text(json.dumps(project))
    for name in ("Model", "Stage2Model", "Stage2Trace", "Trace"):
        shutil.copyfile(SPECS / (name + ".antt"), src / (name + ".antt"))
    for name in ("Laws", "Loops", "Codec", "Stage2Laws"):
        shutil.copyfile(PROOFS / (name + ".antt"), src / (name + ".antt"))
    (src / "Lib.antt").write_text(
        "pub mod Model\npub mod Stage2Model\npub mod Stage2Trace\npub mod Trace\npub mod Laws\npub mod Loops\npub mod Codec\npub mod Stage2Laws\npub mod Cases\n"
    )
    (src / "Cases.antt").write_text("\n".join(witnesses()))


def negatives(antt, work):
    for module, label, old, new, theorem in MUTATIONS:
        path = work / f"src/{module}.antt"
        original = path.read_text()
        if original.count(old) != 1:
            raise RuntimeError(f"{label} mutation target changed")
        # Quantified laws and loop-step theorems live in their own modules.
        # Stage 2 model mutations must fail the corresponding Stage2Laws theorem.
        # The other mutations must fail one of the fixed exchange witnesses.
        if module in ("Laws", "Loops", "Stage2Laws"):
            target = f"src/{module}.antt"
        elif module == "Stage2Model":
            target = "src/Stage2Laws.antt"
        else:
            target = "src/Cases.antt"
        path.write_text(original.replace(old, new))
        try:
            result = subprocess.run(
                [antt, "check", "--no-cache", "--no-advice", target],
                cwd=work,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            expected = (
                rf"^{re.escape(target)}:\d+:\d+: (?:TypeMismatch|NoProofFound): .*in `{theorem}`"
            )
            if result.returncode != 1 or not re.search(expected, result.stdout, re.M):
                raise RuntimeError(
                    f"no proof rejection for {label}, exit {result.returncode}\n{result.stdout[:800]}"
                )
            print(f"Rejected {label} mutation at {theorem}")
        finally:
            path.write_text(original)


def check_adapter(antt, work):
    # Keep the dependency on Rattle's actual Exchange and native strings
    # separate from the smaller, nat-only model and its dual-kernel replay.
    rattle = ROOT.parent / "rattle"
    logic = rattle / "rattle/logic"
    project = {
        "name": "CpgeChecks",
        "mounts": {
            "Rattle.capgate_core.specs": ".",
            "RattleDenotation": str(logic / "semantics/denotation"),
            "RattleIntegers": str(logic / "semantics/integers"),
            "RattleGuarantees": str(logic / "guarantees"),
            "std": str(rattle / "antt/lib"),
            "native": str(rattle / "antt/lib/native"),
        },
        "native-extensions": ["nat", "char", "string"],
    }
    src = work / "src"
    src.mkdir(parents=True)
    (work / "antt-project.json").write_text(json.dumps(project))
    modules = ("Model", "Trace", "Stage2Trace", "Adapter", "Stage2Adapter", "AdapterCases")
    for name in modules:
        source = Path(__file__).parent if name == "AdapterCases" else SPECS
        shutil.copyfile(source / f"{name}.antt", src / f"{name}.antt")
    (src / "Lib.antt").write_text("".join(f"pub mod {name}\n" for name in modules))
    inspect_report(antt, work, modules, project["native-extensions"])


def inspect_report(antt, work, modules, extensions):
    # This fresh run measures only the standalone mathematical project.
    result = subprocess.check_output([antt, "report", "--no-cache", "src"], cwd=work)
    report = json.loads(result)
    trust = report["trust"]
    if (
        report["verdict"] != "accepted"
        or trust["assumed"]
        or trust["on_trust_by_module"]
    ):
        raise RuntimeError("standalone theorem check failed or relied on an assumption")
    if trust["native_extensions"] != extensions or trust["cached_with_natives"]:
        raise RuntimeError("unexpected native extension or cached dependency")
    required = {"CpgeChecks." + name for name in modules}
    for module in report["modules"]:
        counts = module["counts"]
        flags = (
            "axioms",
            "with_holes",
            "admitted_by_signature",
            "rejected",
            "undetermined",
        )
        if (
            not module["kernel_checked"]
            or not module["elaborated_this_run"]
            or any(counts[key] for key in flags)
        ):
            raise RuntimeError(f"unqualified standalone module {module['name']}")
        if module["name"] in required and counts["admitted"] > 0:
            required.remove(module["name"])
            largest = module["steps"]["largest_task"]
            print(
                f"{module['name']} maximum steps, elaboration {largest['elaboration']}, kernel {largest['kernel']}"
            )
    if required:
        raise RuntimeError(f"missing standalone evidence for {sorted(required)}")
    print(
        f"Standalone checks admitted {report['sums']['admitted']} declarations with native {', '.join(extensions)}, step limit {report['limits']['steps']}"
    )


def recheck(antt, core, work, extensions, claims):
    # Never let one project's dependency closure or native extensions leak
    # into the other. Each cache is created under a fresh temporary project.
    cache = work / "empty-cache"
    env = {**os.environ, "ANTT_CACHE_DIR": str(cache)}
    subprocess.run([antt, "check", "src"], cwd=work, env=env, check=True)
    command = [core, "--kernel", "both", "--allow-native-ext", extensions, "--hashes"]
    for claim in claims:
        command.extend(["--show", f"CpgeChecks.{claim}"])
    subprocess.run([*command, cache], cwd=work, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--antt", default="antt")
    parser.add_argument(
        "--both",
        metavar="ANTT_CORE",
        help="also recheck both fresh Linux caches with both kernels",
    )
    args = parser.parse_args()
    subprocess.run(
        [sys.executable, ROOT / "scripts/verification/check_toolchain.py"], check=True
    )
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        assemble(work)
        check_adapter(args.antt, work / "adapter")
        inspect_report(
            antt=args.antt,
            work=work,
            modules=("Model", "Stage2Model", "Stage2Trace", "Codec", "Trace", "Laws", "Loops", "Stage2Laws", "Cases"),
            extensions=["nat"],
        )
        if args.both:
            recheck(
                args.antt,
                args.both,
                work,
                "nat",
                (
                    "Laws.allow_edge",
                    "Laws.allow_edge_v2",
                    "Laws.contains_v2_trans",
                    "Laws.carve_out_contains_sound",
                    "Laws.allow_ancestor_v2",
                    "Laws.quota_checked_bound",
                    "Laws.never_clears_v2",
                    "Laws.sequence_update_v2",
                    "Laws.sequence_history_v2",
                    "Codec.frame_round_trip",
                    "Codec.fields_round_trip",
                    "Laws.sequence_history",
                    "Loops.blank_v2_eq_blank",
                    "Loops.overwrite_step",
                    "Loops.automaton_step",
                    "Stage2Laws.pad_total_mod_128",
                    "Stage2Laws.sha512_pad_mod_128",
                    "Stage2Laws.sha512_pad_marker",
                    "Stage2Laws.sha384_slot_tail_zero",
                    "Stage2Laws.transcript_injective",
                    "Stage2Laws.spans_zero_gap_zero_overlap",
                    "Stage2Laws.canonical_spans_cover_submission_exact",
                    "Stage2Laws.signer_chain_linkage",
                    "Stage2Laws.stage2_decision_equiv",
                ),
            )
            recheck(
                args.antt,
                args.both,
                work / "adapter",
                "nat,char,string",
                ("AdapterCases.short_write", "AdapterCases.extra_buffer"),
            )
        negatives(args.antt, work)


if __name__ == "__main__":
    main()
