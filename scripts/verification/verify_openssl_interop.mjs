#!/usr/bin/env node
// Bidirectional OpenSSL 3.5+ <-> capgate-crypto interop verifier (Spec 0001 §4.A.1, RFC 10073, FIPS 204, RFC 8032).
// Verifies BOTH OpenSSL-signed and capgate-crypto-signed vectors across:
//   - Suite 1: RFC 10073 id-MLDSA65-Ed25519-SHA512 (ML-DSA-65 + Ed25519 over M')
//   - Suite 2: Pure FIPS 204 ML-DSA-87 over T with binary context C(d)
//   - Suite 3: Strict RFC 8032 Ed25519 over SHA-512(T)
//
// Usage:
//   node scripts/verification/verify_openssl_interop.mjs [--openssl /path/to/openssl] [--require-openssl35]
//   node scripts/verification/verify_openssl_interop.mjs --generate-openssl-side [--openssl /path/to/openssl]

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTOR_PATH = resolve(__dirname, '../../docs/vectors/crypto-interop-v1.json');

const CONTEXT_PREFIX = Buffer.from('capgate/v1', 'ascii');
const RFC10073_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');
const RFC10073_LABEL = Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512', 'ascii');

const SPKI_PREFIX_MLDSA65 = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const SPKI_PREFIX_MLDSA87 = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
const SPKI_PREFIX_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

function findOpenssl(explicit) {
  const candidates = explicit
    ? [explicit]
    : [process.env.OPENSSL_BIN, '/opt/homebrew/opt/openssl@3/bin/openssl', '/opt/homebrew/bin/openssl', 'openssl'].filter(
        Boolean,
      );
  for (const bin of candidates) {
    try {
      const out = execFileSync(bin, ['version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      const m = out.match(/^OpenSSL\s+(\d+)\.(\d+)\.(\d+)/);
      if (m) {
        const major = Number(m[1]);
        const minor = Number(m[2]);
        if (major > 3 || (major === 3 && minor >= 5)) {
          return { bin, version: out };
        }
      }
    } catch {
      // try next candidate
    }
  }
  return null;
}

function buildContext(domain) {
  return Buffer.concat([CONTEXT_PREFIX, Buffer.from([domain])]);
}

function buildTranscript(suite, domain, payload) {
  const ctx = buildContext(domain);
  const ctxLen = Buffer.alloc(4);
  ctxLen.writeUInt32LE(ctx.length, 0);
  const payLen = Buffer.alloc(8);
  payLen.writeBigUInt64LE(BigInt(payload.length), 0);
  return Buffer.concat([CONTEXT_PREFIX, Buffer.from([suite, domain]), ctxLen, ctx, payLen, payload]);
}

function compositeMessageRep(transcript, ctx) {
  const prehash = createHash('sha512').update(transcript).digest();
  return Buffer.concat([RFC10073_PREFIX, RFC10073_LABEL, Buffer.from([ctx.length]), ctx, prehash]);
}

function opensslVerify(bin, tmp, spkiDer, message, sig, extraArgs) {
  const pubPath = join(tmp, 'pub.der');
  const msgPath = join(tmp, 'msg.bin');
  const sigPath = join(tmp, 'sig.bin');
  writeFileSync(pubPath, spkiDer);
  writeFileSync(msgPath, message);
  writeFileSync(sigPath, sig);
  try {
    execFileSync(
      bin,
      ['pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', pubPath, '-rawin', '-in', msgPath, '-sigfile', sigPath, ...extraArgs],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    return true;
  } catch (err) {
    // Negative cases must fail signature verification, never pass due to
    // an unavailable command, malformed key or unsupported option.
    if (err.status !== 1 || !err.stdout?.toString().includes('Signature Verification Failure')) throw err;
    return false;
  }
}

function flipLastByte(buf) {
  const copy = Buffer.from(buf);
  copy[copy.length - 1] ^= 0x01;
  return copy;
}

function verifyVector(bin, tmp, vec) {
  const suite = vec.suite;
  const domain = vec.domain;
  const payload = Buffer.from(vec.payload_hex, 'hex');
  const pk = Buffer.from(vec.public_key_hex, 'hex');
  const sig = Buffer.from(vec.signature_hex, 'hex');
  const transcript = buildTranscript(suite, domain, payload);
  const ctx = buildContext(domain);

  if (suite === 1) {
    if (pk.length !== 1952 + 32) throw new Error(`${vec.name}: bad hybrid pk len ${pk.length}`);
    if (sig.length !== 3309 + 64) throw new Error(`${vec.name}: bad hybrid sig len ${sig.length}`);
    const mlPk = pk.subarray(0, 1952);
    const edPk = pk.subarray(1952);
    const mlSig = sig.subarray(0, 3309);
    const edSig = sig.subarray(3309);
    const mPrime = compositeMessageRep(transcript, ctx);

    const mlSpki = Buffer.concat([SPKI_PREFIX_MLDSA65, mlPk]);
    const edSpki = Buffer.concat([SPKI_PREFIX_ED25519, edPk]);
    const labelHex = RFC10073_LABEL.toString('hex');

    if (!opensslVerify(bin, tmp, mlSpki, mPrime, mlSig, ['-pkeyopt', `hexcontext-string:${labelHex}`])) {
      throw new Error(`${vec.name}: OpenSSL ML-DSA-65 component verification failed`);
    }
    if (!opensslVerify(bin, tmp, edSpki, mPrime, edSig, [])) {
      throw new Error(`${vec.name}: OpenSSL Ed25519 component verification failed`);
    }
    // Negative checks: flipping ML-DSA-65 sig, Ed25519 sig, or context must fail.
    if (opensslVerify(bin, tmp, mlSpki, mPrime, flipLastByte(mlSig), ['-pkeyopt', `hexcontext-string:${labelHex}`])) {
      throw new Error(`${vec.name}: tampered ML-DSA-65 sig unexpectedly passed`);
    }
    if (opensslVerify(bin, tmp, edSpki, mPrime, flipLastByte(edSig), [])) {
      throw new Error(`${vec.name}: tampered Ed25519 sig unexpectedly passed`);
    }
    if (opensslVerify(bin, tmp, mlSpki, mPrime, mlSig, ['-pkeyopt', 'context-string:WRONG-LABEL'])) {
      throw new Error(`${vec.name}: wrong RFC 10073 label unexpectedly passed`);
    }
  } else if (suite === 2) {
    if (pk.length !== 2592) throw new Error(`${vec.name}: bad mldsa87 pk len ${pk.length}`);
    if (sig.length !== 4627) throw new Error(`${vec.name}: bad mldsa87 sig len ${sig.length}`);
    const mlSpki = Buffer.concat([SPKI_PREFIX_MLDSA87, pk]);
    const ctxHex = ctx.toString('hex');
    if (!opensslVerify(bin, tmp, mlSpki, transcript, sig, ['-pkeyopt', `hexcontext-string:${ctxHex}`])) {
      throw new Error(`${vec.name}: OpenSSL pure ML-DSA-87 verification failed`);
    }
    if (opensslVerify(bin, tmp, mlSpki, transcript, flipLastByte(sig), ['-pkeyopt', `hexcontext-string:${ctxHex}`])) {
      throw new Error(`${vec.name}: tampered ML-DSA-87 sig unexpectedly passed`);
    }
    const wrongCtxHex = buildContext(domain === 2 ? 4 : 2).toString('hex');
    if (opensslVerify(bin, tmp, mlSpki, transcript, sig, ['-pkeyopt', `hexcontext-string:${wrongCtxHex}`])) {
      throw new Error(`${vec.name}: wrong ML-DSA-87 domain context unexpectedly passed`);
    }
  } else if (suite === 3) {
    if (pk.length !== 32) throw new Error(`${vec.name}: bad ed25519 pk len ${pk.length}`);
    if (sig.length !== 64) throw new Error(`${vec.name}: bad ed25519 sig len ${sig.length}`);
    const edSpki = Buffer.concat([SPKI_PREFIX_ED25519, pk]);
    const digest = createHash('sha512').update(transcript).digest();
    if (!opensslVerify(bin, tmp, edSpki, digest, sig, [])) {
      throw new Error(`${vec.name}: OpenSSL Ed25519 verification failed`);
    }
    if (opensslVerify(bin, tmp, edSpki, digest, flipLastByte(sig), [])) {
      throw new Error(`${vec.name}: tampered Ed25519 sig unexpectedly passed`);
    }
  } else {
    throw new Error(`${vec.name}: unknown suite ${suite}`);
  }
}

function generateOpensslSide(bin) {
  const tmp = mkdtempSync(join(tmpdir(), 'capgate-ossl-gen-'));
  try {
    const genKeyRaw = (alg, prefixLen) => {
      const sk = join(tmp, `${alg}-${Math.random().toString(16).slice(2)}.pem`);
      const pkDer = join(tmp, `${alg}-${Math.random().toString(16).slice(2)}.der`);
      execFileSync(bin, ['genpkey', '-algorithm', alg, '-out', sk], { stdio: 'ignore' });
      execFileSync(bin, ['pkey', '-in', sk, '-pubout', '-outform', 'DER', '-out', pkDer], { stdio: 'ignore' });
      const rawPk = readFileSync(pkDer).subarray(prefixLen);
      return { sk, rawPk };
    };
    const signRaw = (sk, message, extraArgs) => {
      const msgPath = join(tmp, 'sign-msg.bin');
      const sigPath = join(tmp, 'sign-out.bin');
      writeFileSync(msgPath, message);
      execFileSync(bin, ['pkeyutl', '-sign', '-inkey', sk, '-rawin', '-in', msgPath, '-out', sigPath, ...extraArgs], {
        stdio: 'ignore',
      });
      return readFileSync(sigPath);
    };

    // Suite 1: Hybrid ML-DSA-65 + Ed25519 (RFC 10073)
    const p1 = Buffer.from('openssl-hybrid-action-v1', 'utf8');
    const t1 = buildTranscript(1, 4, p1);
    const m1 = compositeMessageRep(t1, buildContext(4));
    const ml65 = genKeyRaw('ML-DSA-65', SPKI_PREFIX_MLDSA65.length);
    const ed1 = genKeyRaw('ED25519', SPKI_PREFIX_ED25519.length);
    const ml65Sig = signRaw(ml65.sk, m1, ['-pkeyopt', `hexcontext-string:${RFC10073_LABEL.toString('hex')}`]);
    const ed1Sig = signRaw(ed1.sk, m1, []);

    // Suite 2: Pure ML-DSA-87 (FIPS 204)
    const p2 = Buffer.from('openssl-mldsa87-root-grant-v1', 'utf8');
    const t2 = buildTranscript(2, 2, p2);
    const ml87 = genKeyRaw('ML-DSA-87', SPKI_PREFIX_MLDSA87.length);
    const ml87Sig = signRaw(ml87.sk, t2, ['-pkeyopt', `hexcontext-string:${buildContext(2).toString('hex')}`]);

    // Suite 3: Strict Ed25519 (RFC 8032)
    const p3 = Buffer.from('openssl-ed25519-revocation-v1', 'utf8');
    const t3 = buildTranscript(3, 5, p3);
    const d3 = createHash('sha512').update(t3).digest();
    const ed3 = genKeyRaw('ED25519', SPKI_PREFIX_ED25519.length);
    const ed3Sig = signRaw(ed3.sk, d3, []);

    return [
      {
        name: 'openssl_suite1_hybrid_action',
        signer: 'openssl',
        suite: 1,
        domain: 4,
        payload_hex: p1.toString('hex'),
        public_key_hex: Buffer.concat([ml65.rawPk, ed1.rawPk]).toString('hex'),
        signature_hex: Buffer.concat([ml65Sig, ed1Sig]).toString('hex'),
      },
      {
        name: 'openssl_suite2_mldsa87_root_grant',
        signer: 'openssl',
        suite: 2,
        domain: 2,
        payload_hex: p2.toString('hex'),
        public_key_hex: ml87.rawPk.toString('hex'),
        signature_hex: ml87Sig.toString('hex'),
      },
      {
        name: 'openssl_suite3_ed25519_revocation',
        signer: 'openssl',
        suite: 3,
        domain: 5,
        payload_hex: p3.toString('hex'),
        public_key_hex: ed3.rawPk.toString('hex'),
        signature_hex: ed3Sig.toString('hex'),
      },
    ];
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

const args = process.argv.slice(2);
let explicitBin = null;
let require35 = false;
let genMode = false;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--openssl') {
    explicitBin = args[++i];
    if (!explicitBin || explicitBin.startsWith('--')) throw new Error('--openssl requires a binary path');
  } else if (args[i] === '--require-openssl35') {
    require35 = true;
  } else if (args[i] === '--generate-openssl-side') {
    genMode = true;
  } else {
    console.error(`unknown argument: ${args[i]}`);
    process.exit(2);
  }
}

const found = findOpenssl(explicitBin);
if (!found) {
  const msg = 'OpenSSL 3.5+ (with ML-DSA-65/87 support) not found in PATH or Homebrew';
  if (require35 || genMode) {
    console.error(`error: ${msg}`);
    process.exit(2);
  }
  console.log(`SKIP: ${msg}; re-run with --require-openssl35 on a host with OpenSSL 3.5+`);
  process.exit(0);
}

if (genMode) {
  const vecs = generateOpensslSide(found.bin);
  process.stdout.write(JSON.stringify({ openssl_version: found.version, vectors: vecs }, null, 2) + '\n');
  process.exit(0);
}

const doc = JSON.parse(readFileSync(VECTOR_PATH, 'utf8'));
const tmp = mkdtempSync(join(tmpdir(), 'capgate-ossl-ver-'));
try {
  const expected = new Set(['openssl', 'capgate-crypto'].flatMap(
    signer => [1, 2, 3].map(suite => signer + '/' + suite),
  ));
  for (const vec of doc.vectors) {
    if (!expected.delete(vec.signer + '/' + vec.suite)) throw new Error('unexpected or repeated interop case');
    for (const field of ['payload_hex', 'public_key_hex', 'signature_hex']) {
      if (typeof vec[field] !== 'string' || !/^(?:[0-9a-f]{2})+$/.test(vec[field])) throw new Error('invalid ' + field);
    }
    verifyVector(found.bin, tmp, vec);
  }
  if (expected.size) throw new Error('missing interop cases: ' + [...expected].join(', '));
  console.log(`OK: verified ${doc.vectors.length} bidirectional crypto interop vectors with ${found.version}`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
