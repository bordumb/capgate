//! Pure-Rust NIST FIPS 205 stateless hash-based signature scheme `SLH-DSA-SHAKE-256f`.
//!
//! Parameters (FIPS 205 Table 2, Security Category 5, fast variant):
//! - `n = 32`, `h = 68`, `d = 17`, `h' = 4`, `a = 9`, `k = 35`, `lg_w = 4`, `m = 49`
//! - `len_1 = 64`, `len_2 = 3`, `len = 67`
//! - `PK = PK.seed(32) || PK.root(32)` (`64` bytes)
//! - `SK_SEED = SK.seed(32) || SK.prf(32) || PK.seed(32)` (`96` bytes; full `SK` is `128` bytes)
//! - `SIG = R(32) || SIG_FORS(11_200) || SIG_HT(38_624)` (`49,856` bytes)
//!
//! Only pure FIPS 205 `slh_sign` / `slh_verify` (`M' = 0x00 || len(ctx):u8 || ctx || M`,
//! `len(ctx) <= 255`) is implemented; `HashSLH-DSA` (`0x01`) is never accepted (`Spec 0022 §3.2.1`).

use crate::CryptoError;
use digest::{ExtendableOutput, Update};
use shake::Shake256;

const N: usize = 32;
const FULL_H: usize = 68;
const D: usize = 17;
const HP: usize = 4;
const A: usize = 9;
const K: usize = 35;
const WOTS_LEN1: usize = 64;
const WOTS_LEN2: usize = 3;
const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;
const M_BYTES: usize = 49;
const MD_BYTES: usize = 40;
const TREE_BYTES: usize = 8;

pub const SLH_DSA_SHAKE_256F_PK_LEN: usize = 64;
pub const SLH_DSA_SHAKE_256F_SEED_LEN: usize = 96;
pub const SLH_DSA_SHAKE_256F_SK_LEN: usize = 128;
pub const SLH_DSA_SHAKE_256F_SIG_LEN: usize = 49_856;

const FORS_NODE_BYTES: usize = (A + 1) * N;
const FORS_SIG_BYTES: usize = K * FORS_NODE_BYTES;
const XMSS_SIG_BYTES: usize = (WOTS_LEN + HP) * N;

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// 32-byte big-endian FIPS 205 `ADRS` structure (§4.2).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    const fn new() -> Self {
        Self([0u8; 32])
    }

    fn set_layer(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }

    fn set_kp(&mut self, kp: u32) {
        self.0[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    fn kp(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    fn set_chain_or_height(&mut self, val: u32) {
        self.0[24..28].copy_from_slice(&val.to_be_bytes());
    }

    fn set_hash_or_index(&mut self, val: u32) {
        self.0[28..32].copy_from_slice(&val.to_be_bytes());
    }

    fn hash_or_index(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }

    const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn shake_n(parts: &[&[u8]]) -> [u8; N] {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; N];
    h.finalize_xof_into(&mut out);
    out
}

fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], m_prime: &[u8]) -> [u8; M_BYTES] {
    let mut h = Shake256::default();
    h.update(r);
    h.update(pk_seed);
    h.update(pk_root);
    h.update(m_prime);
    let mut out = [0u8; M_BYTES];
    h.finalize_xof_into(&mut out);
    out
}

fn prf(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    shake_n(&[pk_seed, adrs.as_bytes(), sk_seed])
}

fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], m_prime: &[u8]) -> [u8; N] {
    shake_n(&[sk_prf, opt_rand, m_prime])
}

fn thash(pk_seed: &[u8; N], adrs: &Adrs, input: &[u8]) -> [u8; N] {
    shake_n(&[pk_seed, adrs.as_bytes(), input])
}

fn thash_pair(pk_seed: &[u8; N], adrs: &Adrs, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    shake_n(&[pk_seed, adrs.as_bytes(), left, right])
}

fn wots_chain(x: [u8; N], start: u32, steps: u32, pk_seed: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    let mut tmp = x;
    for j in start..(start + steps) {
        adrs.set_hash_or_index(j);
        tmp = thash(pk_seed, adrs, &tmp);
    }
    tmp
}

fn wots_digits(msg: &[u8; N]) -> [u32; WOTS_LEN] {
    let mut out = [0u32; WOTS_LEN];
    let mut csum: u32 = 0;
    for (i, &byte) in msg.iter().enumerate() {
        let hi = u32::from(byte >> 4);
        let lo = u32::from(byte & 0x0f);
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += (15 - hi) + (15 - lo);
    }
    // `len_2 = 3`, `lg_w = 4`: shift `csum` left by `(8 - ((3 * 4) % 8)) % 8 = 4` bits into 2 bytes.
    let shifted = (csum << 4).to_be_bytes();
    out[WOTS_LEN1] = u32::from(shifted[2] >> 4);
    out[WOTS_LEN1 + 1] = u32::from(shifted[2] & 0x0f);
    out[WOTS_LEN1 + 2] = u32::from(shifted[3] >> 4);
    out
}

fn wots_pk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let kp = adrs.kp();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_kp(kp);

    let mut chain_adrs = *adrs;
    chain_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    chain_adrs.set_kp(kp);

    let mut tmp = [0u8; WOTS_LEN * N];
    for i in 0..WOTS_LEN {
        sk_adrs.set_chain_or_height(i as u32);
        let sk_i = prf(pk_seed, sk_seed, &sk_adrs);
        chain_adrs.set_chain_or_height(i as u32);
        let end = wots_chain(sk_i, 0, 15, pk_seed, &mut chain_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&end);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_kp(kp);
    thash(pk_seed, &pk_adrs, &tmp)
}

fn wots_sign(msg: &[u8; N], sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, out_sig: &mut [u8]) {
    let digits = wots_digits(msg);
    let kp = adrs.kp();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_kp(kp);

    let mut chain_adrs = *adrs;
    chain_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    chain_adrs.set_kp(kp);

    for (i, &d) in digits.iter().enumerate() {
        sk_adrs.set_chain_or_height(i as u32);
        let sk_i = prf(pk_seed, sk_seed, &sk_adrs);
        chain_adrs.set_chain_or_height(i as u32);
        let sig_i = wots_chain(sk_i, 0, d, pk_seed, &mut chain_adrs);
        out_sig[i * N..(i + 1) * N].copy_from_slice(&sig_i);
    }
}

fn wots_pk_from_sig(sig: &[u8], msg: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let digits = wots_digits(msg);
    let kp = adrs.kp();
    let mut chain_adrs = *adrs;
    chain_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    chain_adrs.set_kp(kp);

    let mut tmp = [0u8; WOTS_LEN * N];
    for (i, &d) in digits.iter().enumerate() {
        let mut sig_i = [0u8; N];
        sig_i.copy_from_slice(&sig[i * N..(i + 1) * N]);
        chain_adrs.set_chain_or_height(i as u32);
        let end = wots_chain(sig_i, d, 15 - d, pk_seed, &mut chain_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&end);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_kp(kp);
    thash(pk_seed, &pk_adrs, &tmp)
}

fn xmss_node(sk_seed: &[u8; N], idx: u32, height: u32, pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    if height == 0 {
        let mut w_adrs = *adrs;
        w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        w_adrs.set_kp(idx);
        return wots_pk_gen(sk_seed, pk_seed, &w_adrs);
    }
    let left = xmss_node(sk_seed, 2 * idx, height - 1, pk_seed, adrs);
    let right = xmss_node(sk_seed, 2 * idx + 1, height - 1, pk_seed, adrs);
    let mut t_adrs = *adrs;
    t_adrs.set_type_and_clear(ADRS_TREE);
    t_adrs.set_chain_or_height(height);
    t_adrs.set_hash_or_index(idx);
    thash_pair(pk_seed, &t_adrs, &left, &right)
}

/// Compute all `16` leaves of the height-4 XMSS subtree once, fill the `4` auth siblings for
/// `idx`, sign leaf `idx`, and return the subtree root in a single pass (`16` WOTS evaluations
/// instead of `15` redundant recursive evaluations + WOTS re-verification).
fn xmss_sign_and_root(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    idx: u32,
    pk_seed: &[u8; N],
    adrs: &Adrs,
    out_sig: &mut [u8],
) -> [u8; N] {
    let mut nodes = [[0u8; N]; 1 << HP];
    for (leaf_i, slot) in nodes.iter_mut().enumerate() {
        let mut w_adrs = *adrs;
        w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        w_adrs.set_kp(leaf_i as u32);
        *slot = wots_pk_gen(sk_seed, pk_seed, &w_adrs);
    }
    let mut width = 1usize << HP;
    let mut t_adrs = *adrs;
    t_adrs.set_type_and_clear(ADRS_TREE);
    for j in 0..HP {
        let sib = ((idx as usize) >> j) ^ 1;
        let off = (WOTS_LEN + j) * N;
        out_sig[off..off + N].copy_from_slice(&nodes[sib]);
        width >>= 1;
        t_adrs.set_chain_or_height((j + 1) as u32);
        for parent_i in 0..width {
            t_adrs.set_hash_or_index(parent_i as u32);
            let left = nodes[2 * parent_i];
            let right = nodes[2 * parent_i + 1];
            nodes[parent_i] = thash_pair(pk_seed, &t_adrs, &left, &right);
        }
    }
    let mut w_adrs = *adrs;
    w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    w_adrs.set_kp(idx);
    wots_sign(msg, sk_seed, pk_seed, &w_adrs, &mut out_sig[..WOTS_LEN * N]);
    nodes[0]
}

fn xmss_pk_from_sig(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    let mut w_adrs = *adrs;
    w_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    w_adrs.set_kp(idx);
    let mut node = wots_pk_from_sig(&sig_xmss[..WOTS_LEN * N], msg, pk_seed, &w_adrs);

    let mut t_adrs = *adrs;
    t_adrs.set_type_and_clear(ADRS_TREE);
    for k in 0..HP {
        t_adrs.set_chain_or_height((k + 1) as u32);
        let off = (WOTS_LEN + k) * N;
        let mut auth_k = [0u8; N];
        auth_k.copy_from_slice(&sig_xmss[off..off + N]);
        t_adrs.set_hash_or_index(idx >> (k + 1));
        if ((idx >> k) & 1) == 0 {
            node = thash_pair(pk_seed, &t_adrs, &node, &auth_k);
        } else {
            node = thash_pair(pk_seed, &t_adrs, &auth_k, &node);
        }
    }
    node
}

fn fors_sk_gen(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs.set_kp(adrs.kp());
    sk_adrs.set_hash_or_index(idx);
    prf(pk_seed, sk_seed, &sk_adrs)
}

fn fors_sign_and_pk(
    md: &[u8],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
    out_sig: &mut [u8],
) -> [u8; N] {
    let indices = fors_indices(md);
    let mut roots = [0u8; K * N];
    for (i, &idx) in indices.iter().enumerate() {
        let tree_base = (i as u32) << A;
        let sk = fors_sk_gen(sk_seed, pk_seed, adrs, tree_base + idx);
        let base_off = i * FORS_NODE_BYTES;
        out_sig[base_off..base_off + N].copy_from_slice(&sk);

        let mut nodes = [[0u8; N]; 1 << A];
        let mut l_adrs = *adrs;
        l_adrs.set_chain_or_height(0);
        for (leaf_j, slot) in nodes.iter_mut().enumerate() {
            let full_idx = tree_base + (leaf_j as u32);
            let leaf_sk = fors_sk_gen(sk_seed, pk_seed, adrs, full_idx);
            l_adrs.set_hash_or_index(full_idx);
            *slot = thash(pk_seed, &l_adrs, &leaf_sk);
        }
        let mut width = 1usize << A;
        let mut n_adrs = *adrs;
        for j in 0..A {
            let sib = ((idx as usize) >> j) ^ 1;
            let off = base_off + (1 + j) * N;
            out_sig[off..off + N].copy_from_slice(&nodes[sib]);
            width >>= 1;
            n_adrs.set_chain_or_height((j + 1) as u32);
            let level_base = (i as u32) << (A - 1 - j);
            for parent_j in 0..width {
                n_adrs.set_hash_or_index(level_base + (parent_j as u32));
                let left = nodes[2 * parent_j];
                let right = nodes[2 * parent_j + 1];
                nodes[parent_j] = thash_pair(pk_seed, &n_adrs, &left, &right);
            }
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&nodes[0]);
    }
    let mut r_adrs = *adrs;
    r_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    r_adrs.set_kp(adrs.kp());
    thash(pk_seed, &r_adrs, &roots)
}

/// Extract `K = 35` 9-bit indices big-endian from the 40-byte FORS message digest (`ceil(35*9/8)=40`).
fn fors_indices(md: &[u8]) -> [u32; K] {
    let mut out = [0u32; K];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut acc = 0u32;
        for b in 0..A {
            let bit_pos = i * A + b;
            let bit = (md[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1;
            acc = (acc << 1) | u32::from(bit);
        }
        *slot = acc;
    }
    out
}

fn fors_pk_from_sig(sig_fors: &[u8], md: &[u8], pk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let indices = fors_indices(md);
    let mut roots = [0u8; K * N];
    let mut f_adrs = *adrs;
    for (i, &idx) in indices.iter().enumerate() {
        let base_off = i * FORS_NODE_BYTES;
        let sk = &sig_fors[base_off..base_off + N];
        f_adrs.set_chain_or_height(0);
        f_adrs.set_hash_or_index(((i as u32) << A) + idx);
        let mut node = thash(pk_seed, &f_adrs, sk);
        for j in 0..A {
            f_adrs.set_chain_or_height((j + 1) as u32);
            let off = base_off + (1 + j) * N;
            let mut auth_j = [0u8; N];
            auth_j.copy_from_slice(&sig_fors[off..off + N]);
            let cur = f_adrs.hash_or_index();
            if ((idx >> j) & 1) == 0 {
                f_adrs.set_hash_or_index(cur >> 1);
                node = thash_pair(pk_seed, &f_adrs, &node, &auth_j);
            } else {
                f_adrs.set_hash_or_index((cur - 1) >> 1);
                node = thash_pair(pk_seed, &f_adrs, &auth_j, &node);
            }
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    let mut r_adrs = *adrs;
    r_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    r_adrs.set_kp(adrs.kp());
    thash(pk_seed, &r_adrs, &roots)
}

fn ht_sign(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    out_ht: &mut [u8],
) {
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    let mut root = *msg;
    for j in 0..D {
        let sig_slice = &mut out_ht[j * XMSS_SIG_BYTES..(j + 1) * XMSS_SIG_BYTES];
        let next_root = xmss_sign_and_root(&root, sk_seed, idx_leaf, pk_seed, &adrs, sig_slice);
        if j < D - 1 {
            root = next_root;
            idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
            idx_tree >>= HP;
            adrs.set_layer((j + 1) as u32);
            adrs.set_tree(idx_tree);
        }
    }
}

fn ht_verify(
    msg: &[u8; N],
    sig_ht: &[u8],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8; N],
) -> bool {
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    let mut node = xmss_pk_from_sig(idx_leaf, &sig_ht[..XMSS_SIG_BYTES], msg, pk_seed, &adrs);
    for j in 1..D {
        idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
        idx_tree >>= HP;
        adrs.set_layer(j as u32);
        adrs.set_tree(idx_tree);
        let sig_slice = &sig_ht[j * XMSS_SIG_BYTES..(j + 1) * XMSS_SIG_BYTES];
        node = xmss_pk_from_sig(idx_leaf, sig_slice, &node, pk_seed, &adrs);
    }
    // Constant-time root comparison over 32 bytes.
    let mut diff = 0u8;
    for (&a, &b) in node.iter().zip(pk_root.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn build_pure_m_prime(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| CryptoError::InvalidSignatureEncoding("SLH-DSA context exceeds 255 bytes"))?;
    let mut m_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
    m_prime.push(0x00);
    m_prime.push(ctx_len);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(msg);
    Ok(m_prime)
}

fn split_h_msg_digest(digest: &[u8; M_BYTES]) -> (&[u8], u64, u32) {
    let md = &digest[..MD_BYTES];
    let mut tree_buf = [0u8; 8];
    tree_buf.copy_from_slice(&digest[MD_BYTES..MD_BYTES + TREE_BYTES]);
    let tree_bits = FULL_H - HP; // 68 - 4 = 64 -> full u64
    debug_assert_eq!(tree_bits, 64);
    let idx_tree = u64::from_be_bytes(tree_buf);
    let idx_leaf = u32::from(digest[MD_BYTES + TREE_BYTES] & 0x0f);
    (md, idx_tree, idx_leaf)
}

fn split_seed(seed_96: &[u8; SLH_DSA_SHAKE_256F_SEED_LEN]) -> ([u8; N], [u8; N], [u8; N]) {
    let mut sk_seed = [0u8; N];
    let mut sk_prf = [0u8; N];
    let mut pk_seed = [0u8; N];
    sk_seed.copy_from_slice(&seed_96[0..N]);
    sk_prf.copy_from_slice(&seed_96[N..2 * N]);
    pk_seed.copy_from_slice(&seed_96[2 * N..3 * N]);
    (sk_seed, sk_prf, pk_seed)
}

fn compute_pk_root(sk_seed: &[u8; N], pk_seed: &[u8; N]) -> [u8; N] {
    let mut adrs = Adrs::new();
    adrs.set_layer((D - 1) as u32);
    xmss_node(sk_seed, 0, HP as u32, pk_seed, &adrs)
}

/// Derive the 64-byte `SLH-DSA-SHAKE-256f` public key `PK.seed(32) || PK.root(32)` from a 96-byte
/// `(SK.seed || SK.prf || PK.seed)` seed (`FIPS 205 §10.1 Algorithm 18`).
pub fn slh_public_key_from_seed(
    seed_96: &[u8; SLH_DSA_SHAKE_256F_SEED_LEN],
) -> [u8; SLH_DSA_SHAKE_256F_PK_LEN] {
    let (sk_seed, _sk_prf, pk_seed) = split_seed(seed_96);
    let pk_root = compute_pk_root(&sk_seed, &pk_seed);
    let mut pk = [0u8; SLH_DSA_SHAKE_256F_PK_LEN];
    pk[..N].copy_from_slice(&pk_seed);
    pk[N..].copy_from_slice(&pk_root);
    pk
}

/// Derive the full 128-byte `SLH-DSA-SHAKE-256f` secret key `SK.seed || SK.prf || PK.seed || PK.root`.
pub fn slh_secret_key_from_seed(
    seed_96: &[u8; SLH_DSA_SHAKE_256F_SEED_LEN],
) -> [u8; SLH_DSA_SHAKE_256F_SK_LEN] {
    let pk = slh_public_key_from_seed(seed_96);
    let mut sk = [0u8; SLH_DSA_SHAKE_256F_SK_LEN];
    sk[..2 * N].copy_from_slice(&seed_96[..2 * N]);
    sk[2 * N..].copy_from_slice(&pk);
    sk
}

/// Pure deterministic FIPS 205 `slh_sign` (`Algorithm 22` + `Algorithm 19` with `addrnd = PK.seed`),
/// producing a canonical 49,856-byte `SLH-DSA-SHAKE-256f` signature over `msg` and `ctx`.
pub fn slh_sign_pure_deterministic(
    seed_96: &[u8; SLH_DSA_SHAKE_256F_SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let pk = slh_public_key_from_seed(seed_96);
    slh_sign_pure_with_pk(seed_96, &pk, msg, ctx)
}

/// Pure deterministic FIPS 205 `slh_sign` reusing a precomputed 64-byte `PK.seed || PK.root`.
pub fn slh_sign_pure_with_pk(
    seed_96: &[u8; SLH_DSA_SHAKE_256F_SEED_LEN],
    pk_64: &[u8; SLH_DSA_SHAKE_256F_PK_LEN],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let m_prime = build_pure_m_prime(msg, ctx)?;
    let (sk_seed, sk_prf, pk_seed) = split_seed(seed_96);
    let mut pk_root = [0u8; N];
    pk_root.copy_from_slice(&pk_64[N..]);
    let r = prf_msg(&sk_prf, &pk_seed, &m_prime);
    let digest = h_msg(&r, &pk_seed, &pk_root, &m_prime);
    let (md, idx_tree, idx_leaf) = split_h_msg_digest(&digest);

    let mut sig = vec![0u8; SLH_DSA_SHAKE_256F_SIG_LEN];
    sig[..N].copy_from_slice(&r);

    let mut fors_adrs = Adrs::new();
    fors_adrs.set_tree(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
    fors_adrs.set_kp(idx_leaf);

    let sig_fors = &mut sig[N..N + FORS_SIG_BYTES];
    let pk_fors = fors_sign_and_pk(md, &sk_seed, &pk_seed, &fors_adrs, sig_fors);

    ht_sign(
        &pk_fors,
        &sk_seed,
        &pk_seed,
        idx_tree,
        idx_leaf,
        &mut sig[N + FORS_SIG_BYTES..],
    );
    Ok(sig)
}

/// Pure FIPS 205 `slh_verify` (`Algorithm 24` + `Algorithm 20`) over `msg`, `ctx` (`<= 255` bytes),
/// 64-byte public key, and 49,856-byte signature.
pub fn slh_verify_pure(
    pk_raw: &[u8],
    msg: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if pk_raw.len() != SLH_DSA_SHAKE_256F_PK_LEN {
        return Err(CryptoError::InvalidKeyEncoding(
            "slh-dsa-shake-256f pk length",
        ));
    }
    if signature.len() != SLH_DSA_SHAKE_256F_SIG_LEN {
        return Err(CryptoError::InvalidSignatureEncoding(
            "slh-dsa-shake-256f sig length",
        ));
    }
    let m_prime = build_pure_m_prime(msg, ctx)?;
    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    pk_seed.copy_from_slice(&pk_raw[..N]);
    pk_root.copy_from_slice(&pk_raw[N..]);

    let mut r = [0u8; N];
    r.copy_from_slice(&signature[..N]);
    let sig_fors = &signature[N..N + FORS_SIG_BYTES];
    let sig_ht = &signature[N + FORS_SIG_BYTES..];

    let digest = h_msg(&r, &pk_seed, &pk_root, &m_prime);
    let (md, idx_tree, idx_leaf) = split_h_msg_digest(&digest);

    let mut fors_adrs = Adrs::new();
    fors_adrs.set_tree(idx_tree);
    fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
    fors_adrs.set_kp(idx_leaf);

    let pk_fors = fors_pk_from_sig(sig_fors, md, &pk_seed, &fors_adrs);
    if ht_verify(&pk_fors, sig_ht, &pk_seed, idx_tree, idx_leaf, &pk_root) {
        Ok(())
    } else {
        Err(CryptoError::SignatureVerificationFailed)
    }
}
