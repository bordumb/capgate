// Fixed test data only. No application code, real keys, or network dependencies.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const bytes = (...parts) => Buffer.concat(parts.map(p => Buffer.from(p)));
const zero = n => Buffer.alloc(n);
const id = n => Buffer.alloc(16, n);
const u8 = n => Buffer.from([n]);
const u16 = n => { const b = zero(2); b.writeUInt16LE(n); return b; };
const u32 = n => { const b = zero(4); b.writeUInt32LE(n); return b; };
const u64 = n => { const b = zero(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const blob = b => bytes(u32(Buffer.byteLength(b)), b);
const hex = b => b.toString('hex');
const context = d => bytes('capgate/v1', u8(d));
const transcript = (s, d, p) =>
  bytes('capgate/v1', u8(s), u8(d), blob(context(d)), u64(p.length), p);
function digest(d, p, s = 3) {
  const hash = createHash(s === 2 ? 'sha384' : 'sha512').update(transcript(s, d, p)).digest();
  return bytes(hash, zero(64 - hash.length));
}

// Repeated-byte seeds are publicly known. Never import these fixtures into a trust store.
function testKey(n) {
  const pkcs8 = Buffer.from('302e020100300506032b657004220420', 'hex');
  const secret = createPrivateKey({
    format: 'der', type: 'pkcs8', key: bytes(pkcs8, Buffer.alloc(32, n)),
  });
  const pub = createPublicKey(secret);
  const key = bytes(u8(3), pub.export({format: 'der', type: 'spki'}).subarray(-32));
  return { key, kid: digest(1, key).subarray(0, 32), signed(d, body) {
    const message = digest(d, body);
    const sig = sign(null, message, secret);
    assert(verify(null, message, pub, sig));
    assert(!verify(null, digest(d + 1, body), pub, sig));
    return bytes(blob(body), sig);
  }};
}

const [root, issuer, leaf, gateway] = [1, 2, 3, 4].map(testKey);
const version = u16(1);
const deployment = bytes(blob('demo'), id(10));
const lineage = id(11);
const trustEntry = (role, key) => bytes(u8(role), key.key, u64(1), u64(5000), u64(0));
const trust = bytes(version, u64(1), u16(2), trustEntry(1, root), trustEntry(2, gateway));
const policy = bytes(version, deployment, u8(3), u8(1), u64(1), u64(86400), u64(30),
  version, digest(15, trust));
const policyHash = digest(11, policy);
const scope = (mode, path) => bytes(u8(1), u8(mode), u16(path.length), path, zero(128 - path.length));
const parentScope = scope(2, 'src');
const childScope = scope(2, 'src/auth');
const requested = scope(1, 'src/auth/login.rs');
const first = root.signed(2, bytes(version, lineage, u8(0), id(12), root.kid, u8(3),
  issuer.key, deployment, parentScope, u64(3), u8(1), u64(900), u64(1500), zero(64)));
const second = issuer.signed(3, bytes(version, lineage, u8(1), id(13), issuer.kid, u8(3),
  leaf.key, deployment, childScope, u64(1), u8(0), u64(980), u64(1100), digest(9, first)));
const chain = bytes(version, u8(2), first, second);
const chainHash = digest(10, chain);
const call = bytes(version, u8(1), requested, blob(''));
const action = bytes(version, deployment, policyHash, lineage, chainHash, leaf.kid, u64(1),
  id(14), u64(1000), blob(call));
const submission = bytes(blob(chain), leaf.signed(4, action));
const order = bytes(version, deployment, policyHash, lineage, u8(1), id(13), chainHash,
  issuer.kid, id(15), u64(1003));
const signedOrder = issuer.signed(5, order);
const revocation = bytes(blob(chain), signedOrder);
const orderHash = digest(16, signedOrder);

function frame(kind, payload) {
  assert.equal(payload.length, [0, 1584, 160, 128][kind]);
  return bytes('CPGE', version, u8(kind), u8(0), blob(payload));
}
const request = frame(1, bytes('CPGA', version, u8(2), u8(1), u64(1000), u64(0),
  zero(8), u64(1), u64(1), requested, u64(3), u64(1), zero(48),
  u64(900), u64(980), zero(48), u64(1500), u64(1100), zero(48),
  parentScope, childScope, zero(6 * 132), zero(28), digest(4, action), chainHash));
const revoke = frame(2, bytes('CPGR', version, u8(1), u8(0), u64(0), u64(1),
  zero(8), orderHash, chainHash));
const decision = (result, reason, seq, revoked, mask, slot) => frame(3, bytes(
  'CPGD', version, u8(result), u8(reason), u64(seq), u8(revoked), zero(7), u64(mask), slot, zero(32)));
const allow = decision(1, 0, 1, 0, 1, digest(4, action));
const ack = decision(2, 9, 1, 1, 0, orderHash);

const records = [];
let head = zero(64);
function append(domain, at, fields) {
  const common = bytes(version, deployment, u64(records.length + 1), u64(at),
    policyHash, gateway.kid, head);
  const record = bytes(u8(domain), gateway.signed(domain, bytes(common, fields)));
  head = digest(12, record);
  records.push(hex(record));
}
const auth = (n, kind, evidence, input, reply) => bytes(id(n), u8(kind), blob(evidence),
  blob(input), blob(reply), u8(1), zero(32 + 64 + 1));
append(6, 1000, auth(16, 1, submission, request, allow));
const attempt = bytes(id(16), id(17), blob('local'));
append(14, 1001, attempt);
append(7, 1002, bytes(attempt, u64(1001), u8(1), digest(13, Buffer.from('hello'))));
append(6, 1003, auth(18, 2, revocation, revoke, ack));
const deniedAction = bytes(version, deployment, policyHash, lineage, chainHash, leaf.kid, u64(2),
  id(19), u64(1004), blob(call));
const deniedSubmission = bytes(blob(chain), leaf.signed(4, deniedAction));
const deniedRequest = Buffer.from(request);
u64(1004).copy(deniedRequest, 12 + 8);
u64(1).copy(deniedRequest, 12 + 16);
deniedRequest[12 + 24] = 1;
u64(2).copy(deniedRequest, 12 + 32);
digest(4, deniedAction).copy(deniedRequest, 12 + 1456);
const denied = decision(0, 2, 1, 1, 0, zero(64));
append(6, 1004, auth(20, 1, deniedSubmission, deniedRequest, denied));
append(8, 1005, bytes(u64(records.length), head));

// Valid gateway signature, inconsistent evidence. Pure policy still permits this alternate path.
const substituted = Buffer.from(request);
assert.equal(substituted[12 + 68], 115);
substituted[12 + 68] = 83;
const substitutedAuth = bytes(u8(6), gateway.signed(6, bytes(version, deployment, u64(1),
  u64(1000), policyHash, gateway.kid, zero(64), auth(16, 1, submission, substituted, allow))));

// Mutations are pure evaluator fixtures. No gateway should sign these as valid submissions.
const failures = [
  ['reserved', 25, 1, 1], ['inactive-mask', 196, 1, 1], ['invalid-boolean', 24, 2, 1],
  ['reserved-kind', 48, 2, 1], ['zero-request', 40, 0, 1], ['revoked', 24, 1, 2],
  ['stale', 32, 0, 3], ['jump', 32, 2, 3], ['not-yet-valid', 8, 0, 4],
  ['expired', 9, 5, 5], ['capability', 40, 4, 6], ['sibling-prefix', 59, 120, 7],
  ['escalation', 188, 4, 8],
].map(([name, offset, value, reason]) => {
  assert.notEqual(request[12 + offset], value);
  return {name, offset, value, reply: hex(decision(0, reason, 0, reason === 2 ? 1 : 0, 0, zero(64)))};
});
const combined = [
  ['malformed-before-revoked', [[24, 1], [25, 1]], 1, 0],
  ['revoked-before-replay', [[24, 1], [32, 0]], 2, 1],
  ['replay-before-escalation', [[32, 0], [188, 4]], 3, 0],
  ['escalation-before-expiry', [[188, 4], [9, 5]], 8, 0],
  ['sha384-bad-padding', [[7, 2], [1519, 1]], 1, 0],
  ['exhaustion', Array.from({length: 8}, (_, i) => [16 + i, 255]), 3, 0],
].map(([name, edits, reason, revoked]) => ({
  name, edits, reply: hex(decision(0, reason, name === 'exhaustion' ? (1n << 64n) - 1n : 0,
    revoked, 0, zero(64))),
}));
const vectors = {
  trust: hex(trust), policy: hex(policy), call: hex(call), chain: hex(chain),
  submission: hex(submission), revocation: hex(revocation),
  actionTranscript: hex(transcript(3, 4, action)), request: hex(request), allow: hex(allow),
  revoke: hex(revoke), ack: hex(ack), records, head: hex(head),
  substitutedAuth: hex(substitutedAuth), failures, combined,
  framing: [1, 2, 3].map(s => ({
    suite: s, context: hex(context(13)), transcript: hex(transcript(s, 13, Buffer.from('hello'))),
    slot: hex(digest(13, Buffer.from('hello'), s)),
  })),
};
const file = new URL('../../docs/vectors/v1.json', import.meta.url);
const expected = JSON.stringify(vectors, null, 2) + '\n';
if (process.argv.length === 3 && process.argv[2] === '--write') {
  writeFileSync(file, expected);
} else {
  assert.equal(process.argv.length, 2, 'usage: node scripts/verification/check_vectors.mjs [--write]');
  assert(readFileSync(file, 'utf8') === expected, 'fixture bytes changed, review the protocol and vectors');
}
console.log('Checked v1 fixture bytes, Ed25519 test signatures, domain separation and frame lengths.');
