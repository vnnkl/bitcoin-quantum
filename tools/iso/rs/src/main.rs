//! sqisign_rs_bench: time sqisign-rs verification at level I next to BIP-340 Schnorr verification with
//! libsecp256k1 (via FFI), in the same process. Same method and output format as
//! tools/iso/sqisign_bench.c.
//!
//! Operations, each the per-call mean of one batch per round; key and signature decoding included:
//!   schnorr_bip340              secp256k1_xonly_pubkey_parse + secp256k1_schnorrsig_verify
//!   sqisign_verify              standard format (83 + 200 B): PublicKey/Signature::from_bytes + verify
//!   sqisign_compact_verify      dimension-4 compact format (84 + 139 B), the default verifier
//!   sqisign_compact_fast_verify the same signatures with both opt-in speedups the crate documents
//!                               (two kernel points with an image check, one half-chain)
//!
//! Usage: sqisign_rs_bench <rounds>   (1..100001)
use signature::Verifier;
use sqisign_rs::mp::ShakeRng;
use sqisign_rs::sqisign::level1;
use sqisign_rs::{generate, generate_compact, CompactPublicKey, CompactSignature, Level1, PublicKey, Signature};
use sqisign_verify::hd::{hd_verify_bytes_with, HalfChains, HdVerifyOptions, KernelPoints};
use std::os::raw::{c_int, c_uchar, c_uint, c_void};
use std::process::exit;
use std::time::Instant;

const N: usize = sqisign_rs::precomp::p324_3::IBZ_NLIMBS;
const N_SIGS: usize = 8;
const MAX_ROUNDS: usize = 100_001;
const OPS: [(&str, usize); 4] = [
    ("schnorr_bip340", 16),
    ("sqisign_verify", 1),
    ("sqisign_compact_verify", 1),
    ("sqisign_compact_fast_verify", 1),
];
const FAST: HdVerifyOptions =
    HdVerifyOptions { kernel_points: KernelPoints::TwoWithImageCheck, half_chains: HalfChains::One };

#[repr(C)]
struct Keypair([c_uchar; 96]);
#[repr(C)]
struct XonlyPubkey([c_uchar; 64]);

extern "C" {
    fn secp256k1_context_create(flags: c_uint) -> *mut c_void;
    fn secp256k1_keypair_create(ctx: *const c_void, kp: *mut Keypair, seckey: *const c_uchar) -> c_int;
    fn secp256k1_keypair_xonly_pub(ctx: *const c_void, pk: *mut XonlyPubkey, parity: *mut c_int, kp: *const Keypair)
        -> c_int;
    fn secp256k1_xonly_pubkey_serialize(ctx: *const c_void, out: *mut c_uchar, pk: *const XonlyPubkey) -> c_int;
    fn secp256k1_xonly_pubkey_parse(ctx: *const c_void, pk: *mut XonlyPubkey, input: *const c_uchar) -> c_int;
    fn secp256k1_schnorrsig_sign32(ctx: *const c_void, sig: *mut c_uchar, msg: *const c_uchar, kp: *const Keypair,
        aux: *const c_uchar) -> c_int;
    fn secp256k1_schnorrsig_verify(ctx: *const c_void, sig: *const c_uchar, msg: *const c_uchar, len: usize,
        pk: *const XonlyPubkey) -> c_int;
}
const SECP256K1_CONTEXT_NONE: c_uint = 1;

fn die(what: &str) -> ! {
    eprintln!("sqisign_rs_bench: {what}");
    exit(1)
}

/// Same key, message and signature as tools/p521/p521_bench.c.
struct Secp {
    ctx: *mut c_void,
    pk: [u8; 32],
    sig: [u8; 64],
    msg: [u8; 32],
}

impl Secp {
    fn new() -> Self {
        let mut s = Secp { ctx: std::ptr::null_mut(), pk: [0; 32], sig: [0; 64], msg: [0; 32] };
        let mut seckey = [0u8; 32];
        for i in 0..32 {
            s.msg[i] = (i * 7 + 1) as u8;
            seckey[i] = (i + 1) as u8;
        }
        let mut kp = Keypair([0; 96]);
        let mut xpk = XonlyPubkey([0; 64]);
        // SAFETY: every pointer is to a live, correctly sized buffer; ctx is checked before use.
        let ok = unsafe {
            s.ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
            !s.ctx.is_null()
                && secp256k1_keypair_create(s.ctx, &mut kp, seckey.as_ptr()) == 1
                && secp256k1_keypair_xonly_pub(s.ctx, &mut xpk, std::ptr::null_mut(), &kp) == 1
                && secp256k1_xonly_pubkey_serialize(s.ctx, s.pk.as_mut_ptr(), &xpk) == 1
                && secp256k1_schnorrsig_sign32(s.ctx, s.sig.as_mut_ptr(), s.msg.as_ptr(), &kp, std::ptr::null()) == 1
        };
        if !ok {
            die("secp256k1 setup failed");
        }
        s
    }

    fn verify(&self, sig: &[u8; 64]) -> bool {
        let mut xpk = XonlyPubkey([0; 64]);
        // SAFETY: as above.
        unsafe {
            secp256k1_xonly_pubkey_parse(self.ctx, &mut xpk, self.pk.as_ptr()) == 1
                && secp256k1_schnorrsig_verify(self.ctx, sig.as_ptr(), self.msg.as_ptr(), 32, &xpk) == 1
        }
    }
}

/// One standard and one compact key, each with N_SIGS signatures over distinct 32-byte messages.
struct Iso {
    pk: Vec<u8>,
    sigs: Vec<Vec<u8>>,
    cpk: Vec<u8>,
    csigs: Vec<Vec<u8>>,
    msgs: Vec<[u8; 32]>,
}

impl Iso {
    fn new() -> Self {
        let msgs: Vec<[u8; 32]> =
            (0..N_SIGS).map(|k| std::array::from_fn(|i| (i * 7 + 1 + k) as u8)).collect();
        let mut os = rand_core::OsRng;
        let (pk, sk) = generate::<Level1>(&mut os);
        let sigs = msgs
            .iter()
            .map(|m| sk.sign(m, &mut os).unwrap_or_else(|_| die("signing failed")).to_bytes().to_vec())
            .collect();
        let mut seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut os, &mut seed);
        let mut rng = ShakeRng::new(&seed, b"sqisign_rs_bench");
        let (cpk, csk) = generate_compact::<Level1, N>(level1(), &mut rng).unwrap_or_else(|| die("compact keygen"));
        let csigs = msgs
            .iter()
            .map(|m| csk.sign(m, &mut rng).unwrap_or_else(|_| die("compact signing failed")).as_bytes().to_vec())
            .collect();
        Iso { pk: pk.to_bytes().to_vec(), sigs, cpk: cpk.as_bytes().to_vec(), csigs, msgs }
    }

    fn verify(&self, op: usize, sig: &[u8], msg: &[u8]) -> bool {
        match op {
            1 => match (PublicKey::<Level1>::from_bytes(&self.pk), Signature::<Level1>::from_bytes(sig)) {
                (Ok(pk), Ok(s)) => pk.verify(msg, &s).is_ok(),
                _ => false,
            },
            2 => match (CompactPublicKey::<Level1>::from_bytes(&self.cpk), CompactSignature::<Level1>::from_bytes(sig)) {
                (Ok(pk), Ok(s)) => pk.verify(msg, &s).is_ok(),
                _ => false,
            },
            _ => hd_verify_bytes_with::<Level1>(sig, &self.cpk, msg, &FAST).0.is_ok(),
        }
    }

    fn sig(&self, op: usize, k: usize) -> &[u8] {
        if op == 1 { &self.sigs[k] } else { &self.csigs[k] }
    }
}

fn sample(op: usize, k: usize, secp: &Secp, iso: &Iso) -> Option<f64> {
    let n = OPS[op].1;
    let t0 = Instant::now();
    let mut ok = 0;
    for _ in 0..n {
        let good = if op == 0 { secp.verify(&secp.sig) } else { iso.verify(op, iso.sig(op, k), &iso.msgs[k]) };
        ok += good as usize;
    }
    let dt = t0.elapsed().as_secs_f64() * 1e6 / n as f64;
    (ok == n).then_some(dt)
}

fn sanity(secp: &Secp, iso: &Iso) {
    let mut bad64 = secp.sig;
    bad64[10] ^= 1;
    if !secp.verify(&secp.sig) || secp.verify(&bad64) {
        die("sanity: secp256k1 Schnorr valid/tampered check failed");
    }
    for op in 1..OPS.len() {
        for k in 0..N_SIGS {
            let sig = iso.sig(op, k);
            let mut badsig = sig.to_vec();
            badsig[sig.len() / 2] ^= 1;
            let mut badmsg = iso.msgs[k];
            badmsg[0] ^= 1;
            if !iso.verify(op, sig, &iso.msgs[k]) {
                die(&format!("sanity: a valid signature failed {}", OPS[op].0));
            }
            if iso.verify(op, &badsig, &iso.msgs[k]) || iso.verify(op, sig, &badmsg) {
                die(&format!("sanity: a tampered signature or message verified {}", OPS[op].0));
            }
        }
    }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rounds = match args.get(1).and_then(|a| a.parse::<usize>().ok()) {
        Some(r) if args.len() == 2 && (1..=MAX_ROUNDS).contains(&r) => r,
        _ => {
            eprintln!("usage: {} <rounds 1..{MAX_ROUNDS}>", args[0]);
            exit(64)
        }
    };
    let secp = Secp::new();
    let iso = Iso::new();
    sanity(&secp, &iso);

    let mut samples = vec![vec![0f64; rounds]; OPS.len()];
    for op in 0..OPS.len() {
        sample(op, 0, &secp, &iso).unwrap_or_else(|| die("warm-up verify failed"));
    }
    for r in 0..rounds {
        for j in 0..OPS.len() {
            let op = (r + j) % OPS.len();
            samples[op][r] = sample(op, r % N_SIGS, &secp, &iso).unwrap_or_else(|| die("a verify failed during timing"));
        }
    }

    println!("impl sqisign-rs");
    println!("scheme sqisign_verify SQIsign_p324_3 pk {} sig {}", iso.pk.len(), iso.sigs[0].len());
    println!("scheme sqisign_compact_verify SQIsign_p324_3_compact pk {} sig {}", iso.cpk.len(), iso.csigs[0].len());
    println!("scheme sqisign_compact_fast_verify SQIsign_p324_3_compact pk {} sig {}", iso.cpk.len(), iso.csigs[0].len());
    println!("rounds {rounds}");
    for op in 1..OPS.len() {
        if rounds < N_SIGS {
            break;
        }
        let meds: Vec<f64> = (0..N_SIGS)
            .map(|k| median(&mut samples[op].iter().skip(k).step_by(N_SIGS).copied().collect::<Vec<_>>()))
            .collect();
        let lo = meds.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = meds.iter().copied().fold(0.0, f64::max);
        println!("per_sig_median_us {} {lo:.3} {hi:.3}", OPS[op].0);
    }
    for (op, (name, batch)) in OPS.iter().enumerate() {
        let s = &mut samples[op];
        let med = median(s);
        println!("op {name} batch {batch} median_us {med:.3} min_us {:.3}", s[0]);
    }
}
