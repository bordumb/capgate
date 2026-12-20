# Compatibility plan for 0012–0014

Upgrade gateways first and roll clients back first. Keep signed CGIP v2
handshakes and methods 1–5 byte compatible. New clients use methods 6
(action) and 7 (revocation). Older servers reject these methods. Never
retry via another method. No change to the signed action, receipt, v1
fixtures, CPGE or durable schema. Derived trust rows live only on the
writer connection and disappear on close.

Report version 2 keeps the v1 report layout for success. Failure diagnostics
are prefixed by a stable one-byte category. Status 2 retains the original
receipt after publication failure. Status 3 rejects preflight. Status 4
reports a submission error and status 5 carries the authorization receipt
when dispatch or outcome recording could not be confirmed. The latter
is never an assertion of successful execution. Unknown versions and tags
are unusable replies. Retain diagnostic text for humans only.

Existing Rust consumers can keep the public attempt row and raw tool-call
input for signing. Prefer the typed incomplete attempt API and validated
call constructors. Update exhaustive runtime error matches and callers of
JSON reconstruction to accept the validated type. MCP error data is
additive. Keep old error numbers and normal command output. Rebuild clients
when changing Rust library versions. Rollback needs no data conversion.
