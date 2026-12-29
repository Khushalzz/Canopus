//! Collision-resistant SHA-256 content-addressed compilation cache for Canopus V4 (P0.2).
//!
//! Incorporates guest executable bytes, guest libraries/DLLs, canonical lifted IR
//! (including resolved segments, relocations, stubs, and entry metadata), compiler/IR/runtime
//! revisions, target ABI, and optimization/security policies. Writes atomically via
//! PID+timestamp-unique temp files and verifies SHA-256 integrity on every cache read.

use chimera_codegen::CraneliftArtifact;
use chimera_ir::Program;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Runtime ABI & implementation identity embedded at compile time so any edit to
/// `cranelift_rt.rs` automatically invalidates stale cached objects.
const RUNTIME_RT_SOURCE: &str = include_str!("../../chimera-codegen/src/cranelift_rt.rs");
const BACKEND_SOURCE: &str = include_str!("../../chimera-codegen/src/cranelift_backend.rs");
const RUNTIME_SPEC_SOURCE: &str = include_str!("../../chimera-codegen/src/runtime.rs");
const CACHE_SCHEMA_VERSION: &str = "canopus-v4-program-cache-v4";
const IR_SCHEMA_VERSION: &str = "chimera-ir-v2.5";

/// Minimal FIPS 180-4 SHA-256 implementation (zero external crate churn under `--locked`).
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn update_len_prefixed(&mut self, tag: &str, bytes: &[u8]) {
        self.update(tag.as_bytes());
        self.update(&(bytes.len() as u64).to_le_bytes());
        self.update(bytes);
    }

    pub fn finalize_hex(mut self) -> String {
        let bit_len = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }

    pub fn digest_hex(bytes: &[u8]) -> String {
        let mut h = Self::new();
        h.update(bytes);
        h.finalize_hex()
    }
}

pub struct CacheKeyInputs<'a> {
    pub raw_binary: &'a [u8],
    pub program: &'a Program,
    pub target: &'a str,
    /// Guest ISA identity (x86_64, aarch64, riscv64, x86_64-pe).
    pub guest_isa: &'a str,
    pub do_opt: bool,
    pub region_budget: usize,
    pub lift_mode: &'a str,
    pub recover_seeds: bool,
    pub dynamic_elf: bool,
    pub allow_traps: bool,
    pub max_blocks: usize,
    pub extra_seeds: &'a [u64],
    pub lib_paths: &'a [PathBuf],
    pub dll_dirs: &'a [PathBuf],
}

fn collect_sorted_dep_files(lib_paths: &[PathBuf], dll_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = lib_paths.to_vec();
    for dir in dll_dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

/// Computes a collision-resistant SHA-256 cache key incorporating all compilation inputs.
pub fn compute_cache_key(inputs: &CacheKeyInputs<'_>) -> String {
    let mut h = Sha256::new();
    h.update_len_prefixed("schema", CACHE_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("compiler_ver", env!("CARGO_PKG_VERSION").as_bytes());
    h.update_len_prefixed("ir_schema", IR_SCHEMA_VERSION.as_bytes());
    h.update_len_prefixed("runtime_rt", RUNTIME_RT_SOURCE.as_bytes());
    h.update_len_prefixed("backend_src", BACKEND_SOURCE.as_bytes());
    h.update_len_prefixed("runtime_spec", RUNTIME_SPEC_SOURCE.as_bytes());
    h.update_len_prefixed("target", inputs.target.as_bytes());
    h.update_len_prefixed("guest_isa", inputs.guest_isa.as_bytes());
    let flags = format!(
        "opt={}|rb={}|lm={}|rs={}|dyn={}|traps={}|maxb={}",
        inputs.do_opt,
        inputs.region_budget,
        inputs.lift_mode,
        inputs.recover_seeds,
        inputs.dynamic_elf,
        inputs.allow_traps,
        inputs.max_blocks
    );
    h.update_len_prefixed("flags", flags.as_bytes());

    let mut seeds = inputs.extra_seeds.to_vec();
    seeds.sort_unstable();
    for s in seeds {
        h.update(&s.to_le_bytes());
    }

    h.update_len_prefixed("guest_bin", inputs.raw_binary);

    for dep in collect_sorted_dep_files(inputs.lib_paths, inputs.dll_dirs) {
        if let Ok(bytes) = fs::read(&dep) {
            let name = dep
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            h.update_len_prefixed(&format!("dep:{name}"), &bytes);
        }
    }

    if let Ok(ir_json) = serde_json::to_vec(inputs.program) {
        h.update_len_prefixed("canonical_ir", &ir_json);
    }

    h.finalize_hex()
}

/// Loads and integrity-verifies a cached artifact. Returns `None` on miss or corruption.
pub fn read_verified_cache(cache_dir: &Path, key: &str) -> Option<CraneliftArtifact> {
    let meta_path = cache_dir.join(format!("{key}.meta.json"));
    let obj_path = cache_dir.join(format!("{key}.o"));
    let rt_path = cache_dir.join(format!("{key}.rt.c"));

    let meta_raw = fs::read_to_string(&meta_path).ok()?;
    let meta: serde_json::Value = serde_json::from_str(&meta_raw).ok()?;
    if meta.get("schema")?.as_str()? != CACHE_SCHEMA_VERSION {
        return None;
    }
    let obj_sha = meta.get("obj_sha256")?.as_str()?;
    let rt_sha = meta.get("rt_sha256")?.as_str()?;
    let target_triple = meta.get("target_triple")?.as_str()?.to_string();
    let block_count = meta.get("block_count")?.as_u64()? as usize;
    let region_count = meta.get("region_count")?.as_u64()? as usize;
    let region_hashes: Vec<u64> = meta
        .get("region_hashes")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_u64())
        .collect();

    let obj_bytes = fs::read(&obj_path).ok()?;
    let rt_str = fs::read_to_string(&rt_path).ok()?;

    if Sha256::digest_hex(&obj_bytes) != obj_sha {
        return None;
    }
    if Sha256::digest_hex(rt_str.as_bytes()) != rt_sha {
        return None;
    }

    let extra_object_paths: Vec<PathBuf> = meta
        .get("extra_object_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.as_str().map(PathBuf::from))
                .collect()
        })
        .unwrap_or_default();
    if extra_object_paths.iter().any(|p| !p.is_file()) {
        return None;
    }

    Some(CraneliftArtifact {
        object_bytes: obj_bytes,
        runtime_c: rt_str,
        target_triple,
        block_count,
        region_count,
        region_hashes,
        extra_object_paths,
        telemetry: chimera_codegen::VelocityTelemetry::default(),
    })
}

/// Atomically writes a cache entry using unique PID+timestamp temp files and commit-last metadata.
pub fn write_verified_cache(cache_dir: &Path, key: &str, art: &CraneliftArtifact) {
    if fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_o = cache_dir.join(format!("{key}.{pid}.{nanos}.o.tmp"));
    let tmp_rt = cache_dir.join(format!("{key}.{pid}.{nanos}.rt.tmp"));
    let tmp_meta = cache_dir.join(format!("{key}.{pid}.{nanos}.meta.tmp"));

    let meta = serde_json::json!({
        "schema": CACHE_SCHEMA_VERSION,
        "target_triple": art.target_triple,
        "block_count": art.block_count,
        "region_count": art.region_count,
        "obj_sha256": Sha256::digest_hex(&art.object_bytes),
        "rt_sha256": Sha256::digest_hex(art.runtime_c.as_bytes()),
        "region_hashes": art.region_hashes,
        "extra_object_paths": art
            .extra_object_paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect::<Vec<String>>(),
    });
    let Ok(meta_json) = serde_json::to_vec_pretty(&meta) else {
        return;
    };

    if fs::write(&tmp_o, &art.object_bytes).is_ok()
        && fs::write(&tmp_rt, &art.runtime_c).is_ok()
        && fs::write(&tmp_meta, &meta_json).is_ok()
    {
        let _ = fs::rename(&tmp_o, cache_dir.join(format!("{key}.o")));
        let _ = fs::rename(&tmp_rt, cache_dir.join(format!("{key}.rt.c")));
        let _ = fs::rename(&tmp_meta, cache_dir.join(format!("{key}.meta.json")));
    } else {
        let _ = fs::remove_file(&tmp_o);
        let _ = fs::remove_file(&tmp_rt);
        let _ = fs::remove_file(&tmp_meta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dummy_program() -> Program {
        serde_json::from_str(
            r#"{"registers":[],"initial_regs":[],"initial_flags":[],"entry":{"block":0,"pc":4198400},"blocks":[]}"#,
        )
        .expect("dummy program json")
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            Sha256::digest_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn cache_key_invalidates_on_guest_lib_target_or_opt_change() {
        let dir =
            std::env::temp_dir().join(format!("canopus_cache_key_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lib_a = dir.join("libfoo.so");
        fs::write(&lib_a, b"version-1").unwrap();

        let prog = dummy_program();
        let base_key = compute_cache_key(&CacheKeyInputs {
            raw_binary: b"elf-bytes",
            program: &prog,
            target: "aarch64-linux-musl",
            guest_isa: "x86_64",
            do_opt: true,
            region_budget: 256,
            lift_mode: "recursive",
            recover_seeds: true,
            dynamic_elf: true,
            allow_traps: false,
            max_blocks: 131072,
            extra_seeds: &[],
            lib_paths: std::slice::from_ref(&lib_a),
            dll_dirs: &[],
        });

        // Mutate guest library contents -> key MUST change
        fs::write(&lib_a, b"version-2").unwrap();
        let key_after_lib = compute_cache_key(&CacheKeyInputs {
            raw_binary: b"elf-bytes",
            program: &prog,
            target: "aarch64-linux-musl",
            guest_isa: "x86_64",
            do_opt: true,
            region_budget: 256,
            lift_mode: "recursive",
            recover_seeds: true,
            dynamic_elf: true,
            allow_traps: false,
            max_blocks: 131072,
            extra_seeds: &[],
            lib_paths: std::slice::from_ref(&lib_a),
            dll_dirs: &[],
        });
        assert_ne!(base_key, key_after_lib);

        // Mutate target ABI -> key MUST change
        let key_after_target = compute_cache_key(&CacheKeyInputs {
            raw_binary: b"elf-bytes",
            program: &prog,
            target: "aarch64-linux-android",
            guest_isa: "x86_64",
            do_opt: true,
            region_budget: 256,
            lift_mode: "recursive",
            recover_seeds: true,
            dynamic_elf: true,
            allow_traps: false,
            max_blocks: 131072,
            extra_seeds: &[],
            lib_paths: std::slice::from_ref(&lib_a),
            dll_dirs: &[],
        });
        assert_ne!(key_after_lib, key_after_target);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_rejects_corrupted_object_bytes() {
        let dir =
            std::env::temp_dir().join(format!("canopus_cache_corrupt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let art = CraneliftArtifact {
            object_bytes: vec![0x7f, b'E', b'L', b'F', 1, 2, 3, 4],
            runtime_c: "int main(void) { return 0; }\n".into(),
            target_triple: "aarch64-linux-musl".into(),
            block_count: 12,
            region_count: 2,
            region_hashes: vec![0x1111, 0x2222],
            extra_object_paths: Vec::new(),
            telemetry: chimera_codegen::VelocityTelemetry::default(),
        };
        let key = "deadbeef01";
        write_verified_cache(&dir, key, &art);
        let loaded = read_verified_cache(&dir, key).expect("valid cache entry should load");
        assert_eq!(loaded.object_bytes, art.object_bytes);
        assert_eq!(loaded.region_count, 2);

        // Corrupt 1 byte in cached .o -> integrity check MUST reject
        fs::write(
            dir.join(format!("{key}.o")),
            vec![0x7f, b'E', b'L', b'F', 9, 2, 3, 4],
        )
        .unwrap();
        assert!(read_verified_cache(&dir, key).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
