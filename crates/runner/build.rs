//! The runner's own version: a fingerprint of the runner's and the protocol's source (so a hub-only
//! change doesn't make every machine look out of date) and the day it was built.
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() { files(&p, out) } else { out.push(p) }
    }
}

fn main() {
    let here = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let dirs = [here.join("src"), here.join("..").join("protocol").join("src")];
    let mut all = vec![here.join("Cargo.toml")];
    for d in &dirs {
        println!("cargo:rerun-if-changed={}", d.display());
        files(d, &mut all);
    }
    println!("cargo:rerun-if-changed={}", here.join("Cargo.toml").display());
    all.sort();
    let mut h = Sha256::new();
    for f in &all {
        // line endings differ between checkouts: hash the text with \n
        let text = std::fs::read(f).unwrap_or_default();
        let text: Vec<u8> = text.into_iter().filter(|b| *b != b'\r').collect();
        h.update(f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default().as_bytes());
        h.update(&text);
    }
    let code = hex::encode(&h.finalize()[..4]);
    println!("cargo:rustc-env=LANELY_RUNNER_CODE={code}");
    // the build day, UTC (YYYY-MM-DD)
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 86400).unwrap_or(0) as i64;
    let (y, m, d) = civil(days);
    println!("cargo:rustc-env=LANELY_RUNNER_BUILT={y:04}-{m:02}-{d:02}");
}

/// Days since 1970-01-01 to a date (Howard Hinnant's algorithm).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}
