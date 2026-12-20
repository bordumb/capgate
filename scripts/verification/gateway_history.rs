use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
// Requested Rust heap bytes, excluding allocator overhead and native SQLite allocations.
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

fn allocated(size: usize) {
    let live = LIVE.fetch_add(size as u64, Relaxed) + size as u64;
    PEAK.fetch_max(live, Relaxed);
}

struct Counting;
// SAFETY: all allocation and deallocation operations forward the original
// pointer and layout to the same system allocator. Counters never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        let ptr = unsafe { System.alloc(l) };
        if !ptr.is_null() {
            allocated(l.size());
        }
        ptr
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as u64, Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        let ptr = unsafe { System.realloc(p, l, n) };
        if !ptr.is_null() {
            if n >= l.size() {
                allocated(n - l.size());
            } else {
                LIVE.fetch_sub((l.size() - n) as u64, Relaxed);
            }
        }
        ptr
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
#[ignore = "release benchmark, run alone with --ignored --nocapture"]
fn gateway_history() {
    let require_bounded = std::env::var("CAPGATE_REQUIRE_BOUNDED").as_deref() == Ok("1");
    let mut f = Fixture::new();
    let mut gw = f.config().open(load_secret_key).unwrap();
    let mut seq = 0;
    for target in [100, 1000, 10000] {
        gw.trace_scans();
        let mut scan_steps = 0;
        let mut times = Vec::new();
        let mut allocations = 0;
        let mut decoded = 0;
        let mut scans = 0;
        while seq < target + 20 {
            f.now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            seq += 1;
            let signed = f.action(seq, "src/data");
            capgate_runtime::SCAN_STEPS.store(0, Relaxed);
            let before = ALLOCS.load(Relaxed);
            let start = Instant::now();
            let res = gw.submit_action(&signed).unwrap();
            let elapsed = start.elapsed();
            let count = ALLOCS.load(Relaxed) - before;
            assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
            let work = capgate_runtime::HISTORY_DECODED.swap(0, Relaxed);
            let trust = capgate_runtime::TRUST_SCANS.swap(0, Relaxed);
            if seq > target {
                times.push(elapsed.as_micros());
                allocations += count;
                decoded += work;
                scans += trust;
                scan_steps += capgate_runtime::SCAN_STEPS.load(Relaxed);
            }
            if seq % 1000 == 0 {
                eprintln!("seeded {seq}");
            }
        }
        times.sort_unstable();
        let json = f.dir.join(format!("{target}.jsonl"));
        let side = f.dir.join(format!("{target}.sidecar"));
        let start = Instant::now();
        gw.export_bundle(&json, &side).unwrap();
        let full = start.elapsed();
        let start = Instant::now();
        gw.export_bundle(&json, &side).unwrap();
        let existing = start.elapsed();
        gw.shutdown().unwrap();
        let baseline = LIVE.load(Relaxed);
        PEAK.store(baseline, Relaxed);
        let start = Instant::now();
        gw = f.config().open(load_secret_key).unwrap();
        let reopen_peak_bytes = PEAK.load(Relaxed) - baseline;
        eprintln!(
            "prior={target} median_us={} p95_us={} allocations={} decoded={} decoded_total={decoded} trust_scans_total={scans} fullscan_steps={scan_steps} full={full:?} existing={existing:?} reopen={:?} reopen_peak_bytes={reopen_peak_bytes}",
            times[9],
            times[18],
            allocations / 20,
            decoded / 20,
            start.elapsed()
        );
        if require_bounded {
            assert_eq!((decoded, scans, scan_steps), (0, 0, 0), "historical work at {target}");
        }
    }
    gw.shutdown().unwrap();
}
