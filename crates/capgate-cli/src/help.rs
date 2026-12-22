use super::CliResult;
use std::io::Write;

pub(super) fn is_help(args: &[String]) -> bool {
    matches!(args, [flag] if flag == "--help" || flag == "-h")
}

pub(super) fn print_help(usage: &str) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{usage}")?;
    out.flush()?;
    Ok(())
}

pub(super) fn command_usage(cmd: &str) -> Option<&'static str> {
    match cmd {
        "demo" => Some("Usage: capgate demo [--keep DIR] [--json]"),
        "keygen" => Some(
            "Usage: capgate keygen --suite <hybrid|cnsa2|ed25519|slh-dsa> --out-key PATH --out-pub PATH",
        ),
        "threshold-key" => {
            Some("Usage: capgate threshold-key --threshold <1..4> --member PATH ... --out PATH")
        }
        "cosign" => Some(
            "Usage:\n  \
capgate cosign prepare-grant --threshold-pub PATH --child-pub PATH --audience NAME --workspace ID --match <exact|prefix> --scope PATH (--mask MASK | --ops ...) --not-before SEC --exp SEC --out PATH [--can-delegate]\n  \
capgate cosign prepare-attenuate --threshold-pub PATH --parent-chain PATH --child-pub PATH --match <exact|prefix> --scope PATH (--mask MASK | --ops ...) --not-before SEC --exp SEC --out PATH [--can-delegate]\n  \
capgate cosign prepare-revoke --threshold-pub PATH --target-chain PATH --index <0..7> --policy PATH --out PATH [--issued-at SEC]\n  \
capgate cosign sign-share --intent PATH --signer-key PATH --out PATH\n  \
capgate cosign assemble --intent PATH --share PATH ... --out PATH",
        ),
        "provision" => Some(
            "Usage: capgate provision --audience NAME --workspace ID --profile <default|cnsa2|ed25519|stateless-hash> \
--mode <enforced|cooperative> --epoch N --root-pub PATH --gateway-pub PATH \
--valid-from SEC --valid-until SEC --state PATH --workspace-dir DIR \
[--ttl-limit SEC] [--skew SEC] [--schema <1|2>] [--out-policy PATH] [--out-trust PATH]",
        ),
        "custody" => Some(
            "Usage: capgate custody init --audience NAME --workspace ID --policy PATH --trust PATH \
--valid-from SEC --valid-until SEC --out DIR [--anchor PATH]",
        ),
        "migrate-epoch-windows" => Some(
            "Usage: capgate migrate-epoch-windows --audience NAME --workspace ID --state PATH --effective-intervals PATH",
        ),
        "grant" => Some(
            "Usage: capgate grant --root-key PATH --child-pub PATH --audience NAME --workspace ID \
--match <exact|prefix> --scope PATH (--mask MASK | --ops read_file,list_directory,write_file) \
--not-before SEC --exp SEC --out PATH [--can-delegate] [--namespace ID] \
[--exclude-exact PATH ...] [--exclude-prefix PATH ...] [--quota SLOT:PER_CALL:TOTAL ...] \
[--depends-on CHAIN[:HOP_INDEX] ...]",
        ),
        "attenuate" => Some(
            "Usage: capgate attenuate --parent-key PATH --parent-chain PATH --child-pub PATH \
--match <exact|prefix> --scope PATH (--mask MASK | --ops read_file,list_directory,write_file) \
--not-before SEC --exp SEC --out PATH [--can-delegate] [--namespace ID] \
[--exclude-exact PATH ...] [--exclude-prefix PATH ...] [--quota SLOT:PER_CALL:TOTAL ...] \
[--depends-on CHAIN[:HOP_INDEX] ...]",
        ),
        "access" => Some(
            "Usage:\n  \
capgate access request --store DIR --policy PATH --trust PATH --session-chain PATH --leaf-key PATH --scope PATH (--ops OPS | --mask MASK) --duration <SEC|Nm> [--namespace ID] [--reason TEXT] [--issued-at SEC] [--json]\n  \
capgate access inspect --store DIR --request ID [--issued-at SEC] [--json]\n  \
capgate access status --store DIR --request ID [--issued-at SEC] [--json]\n  \
capgate access prepare-approve --store DIR --request ID --policy PATH --trust PATH --threshold-pub PATH --out PATH [--issuer-chain PATH] [--duration <SEC|Nm>] [--quota SLOT:PER_CALL:TOTAL ...] [--issued-at SEC]\n  \
capgate access approve --store DIR --request ID --policy PATH --trust PATH (--issuer-key PATH | --threshold-pub PATH --intent PATH --share PATH ...) [--issuer-chain PATH] [--duration <SEC|Nm>] [--quota SLOT:PER_CALL:TOTAL ...] [--out PATH] [--issued-at SEC] [--json]\n  \
capgate access deny --store DIR --request ID --policy PATH --trust PATH --decider-key PATH [--issuer-chain PATH] [--issued-at SEC] [--json]\n  \
capgate access cancel --store DIR --request ID --leaf-key PATH [--issued-at SEC] [--json]\n  \
capgate access install --store DIR --request ID --leaf-key PATH [--session ID --session-store DIR] [--out PATH] [--issued-at SEC] [--json]",
        ),
        "revoke" => Some(
            "Usage: capgate revoke --issuer-key PATH --target-chain PATH --index <0..7> --policy PATH \
--out PATH [--issued-at SEC]",
        ),
        "serve" => Some(
            "Usage: capgate serve --audience NAME --workspace ID --state PATH --gateway-key PATH \
--workspace-dir DIR --socket PATH [--socket-mode <0600|0660>] \
[--export-jsonl PATH --export-sidecar PATH] [--events-jsonl PATH] [--max-requests N] [--verify-from-genesis]",
        ),
        "checkpoint" => Some(
            "Usage: capgate checkpoint --audience NAME --workspace ID --state PATH --gateway-key PATH \
--workspace-dir DIR [--export-jsonl PATH --export-sidecar PATH] [--out-anchor PATH] [--verify-from-genesis]",
        ),
        "run" => Some(
            "Usage: capgate run (--workspace NAME --session-store DIR | --demo [--session-store DIR]) \
--grant PATH --policy PATH --trust PATH [--leaf-key PATH (--socket PATH --gateway-pub PATH | --state PATH --gateway-key PATH [--workspace-dir DIR] [--export-jsonl PATH --export-sidecar PATH]) | --state PATH] \
[--mode <enforced|cooperative|auto>] [--changes <read-only|review>] [--session-id ID] [--issued-at SEC] [--json] -- <CMD> [ARGS...]",
        ),
        "session" => Some(
            "Usage:\n  \
capgate session check [--require-enforced] [--json]\n  \
capgate session init-workspace --session-store DIR --source-dir DIR --workspace-name NAME [--policy PATH | --profile <default|cnsa2|ed25519|stateless-hash>] [--json]\n  \
capgate session inspect --session-store DIR --session ID [--json]\n  \
capgate session freeze --session-store DIR --session ID --policy PATH --trust PATH [--state PATH] [--issued-at SEC] [--json]\n  \
capgate session diff --session-store DIR --session ID [--policy PATH --trust PATH] [--state PATH] [--issued-at SEC] [--json]\n  \
capgate session test --session-store DIR --session ID [--json] -- <CMD> [ARGS...]\n  \
capgate session apply --session-store DIR --session ID [--review ID] --reviewer-chain PATH --reviewer-key PATH --audience NAME --workspace ID --state PATH --gateway-key PATH --workspace-dir DIR [--export-jsonl PATH --export-sidecar PATH] [--issued-at SEC] [--json]\n  \
capgate session discard --session-store DIR --session ID [--review ID] --reviewer-chain PATH --reviewer-key PATH --audience NAME --workspace ID --state PATH --gateway-key PATH --workspace-dir DIR [--export-jsonl PATH --export-sidecar PATH] [--issued-at SEC] [--json]",
        ),
        "mcp-proxy" => Some(
            "Usage:\n  \
Split caller: capgate mcp-proxy --socket PATH --gateway-pub PATH (--chain PATH ... --leaf-key PATH [--start-seq N] [--exclude-exact PATH ...] [--exclude-prefix PATH ...] | --principal NAME=CHAIN:KEY ...)\n  \
Cooperative:  capgate mcp-proxy --audience NAME --workspace ID --state PATH --gateway-key PATH \
--workspace-dir DIR (--chain PATH ... --leaf-key PATH [--start-seq N] [--exclude-exact PATH ...] [--exclude-prefix PATH ...] | --principal NAME=CHAIN:KEY ...) [--export-jsonl PATH --export-sidecar PATH]",
        ),
        "sign-action" => Some(
            "Usage: capgate sign-action --chain PATH --leaf-key PATH --policy PATH --seq N \
(--tool <read_file|list_directory|write_file> | --op-bit <0..63>) --path PATH --out PATH \
[--namespace ID] [--content TEXT | --body-file PATH | --offset BYTES --max-bytes BYTES] \
[--expected-pre-state <absent|HEX64>] [--issued-at SEC]\n\
Note: Only Allow increments stream seq; after a Deny receipt, reuse the same --seq on the next fresh action.",
        ),
        "submit" => Some(
            "Usage:\n  \
Split caller: capgate submit --socket PATH --gateway-pub PATH --leaf-key PATH --submission PATH [--allow-denied-receipt] [--json]\n  \
Local store:  capgate submit --audience NAME --workspace ID --state PATH --gateway-key PATH \
--workspace-dir DIR --submission PATH [--export-jsonl PATH --export-sidecar PATH] [--allow-denied-receipt] [--verify-from-genesis] [--json]",
        ),
        "submit-revoke" => Some(
            "Usage:\n  \
Split caller: capgate submit-revoke --socket PATH --gateway-pub PATH --issuer-key PATH --revocation PATH [--json]\n  \
Local store:  capgate submit-revoke --audience NAME --workspace ID --state PATH --gateway-key PATH \
--workspace-dir DIR --revocation PATH [--export-jsonl PATH --export-sidecar PATH] [--verify-from-genesis] [--json]",
        ),
        "verify-receipt" => Some(
            "Usage: capgate verify-receipt --audience NAME --workspace ID --jsonl PATH --sidecar PATH \
--trusted-history PATH --effective-intervals PATH [--anchor PATH] [--witness-proof PATH --witness-key PATH] \
[--require-anchor] [--require-final-anchor] [--redacted [--omission-manifest PATH]] \
[--strict-verdict --release-manifest PATH --publisher-key PATH] [--unit-catalog PATH] [--check-host-claim] [--json]",
        ),
        "audit" => Some(
            "Usage:\n  \
capgate audit explain INCIDENT --trust CUSTODY [--path PATH] [--operation TOOL] \
[--receipt ID] [--operation-id ID] [--grant DIGEST] [--since SEC] [--until SEC] \
[--output-for RECEIPT --output FILE] [--input-for RECEIPT --input FILE] \
[--effect-for RECEIPT --effect FILE] [--witness-proof PATH --witness-key PATH] \
[--unit-catalog PATH] [--show-paths] [--require-final-anchor] \
[--strict-verdict --release-manifest PATH --publisher-key PATH] [--json]\n  \
capgate audit redact --evidence SRC_DIR --trust CUSTODY --out DST_DIR [--keep-path PREFIX ...] \
[--keep-receipt ID ...] [--withhold-all-payloads] [--require-final-anchor] [--json]\n  \
capgate audit merge-enclaves --mission-trust PATH (--mission-grant PATH | [--namespace ID] --mission-quota SLOT:TOTAL ...) \
--enclave DIR ... --trust DIR ... [--label NAME ...] [--unit-catalog PATH] [--allow-host-asserted-costs] [--require-final-anchor] [--json]",
        ),
        "policy" => Some(
            "Usage:\n  \
capgate policy suggest --evidence DIR --trust DIR --subject ROLE --out FILE [--inventory FILE] [--operation TOOL | --namespace ID --op-bit <0..63>] [--within-grant CHAIN] [--unit-catalog FILE] [--carve-outs] [--quotas] [--allow-unanchored-suffix] [--include-writes] [--show-paths]\n  \
capgate policy simulate --evidence DIR --trust DIR --candidate FILE [--unit-catalog FILE] [--include-writes] [--show-paths]",
        ),
        _ => None,
    }
}
