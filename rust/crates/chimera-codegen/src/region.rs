//! Scalable region-based CFG partitioning using iterative Tarjan's SCC
//! and natural function-boundary recovery.
//!
//! Eliminates Cranelift's monolithic single-function scaling bottleneck by
//! partitioning an arbitrarily large `chimera_ir::Program` into bounded
//! compilation regions (each compiled as an independent native AArch64 function)
//! while preserving intra-region loops and exact guest-PC mappings.

use chimera_ir::{Block, Key, Program, Terminator};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Byte order of the guest ISA (ASCENSION ISA-neutral streaming & cache isolation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

impl Endianness {
    pub fn as_str(self) -> &'static str {
        match self {
            Endianness::Little => "le",
            Endianness::Big => "be",
        }
    }
}

/// ISA-neutral descriptor folded into VELOCITY region cache keys and streaming pipelines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsaProfile {
    pub isa_name: &'static str,
    pub addr_width_bits: u8,
    pub endianness: Endianness,
    pub min_insn_align: u8,
    pub abi_key: &'static str,
}

impl IsaProfile {
    pub const fn x86_64_linux() -> Self {
        Self {
            isa_name: "x86_64",
            addr_width_bits: 64,
            endianness: Endianness::Little,
            min_insn_align: 1,
            abi_key: "sysv_amd64",
        }
    }

    pub const fn x86_64_pe() -> Self {
        Self {
            isa_name: "x86_64",
            addr_width_bits: 64,
            endianness: Endianness::Little,
            min_insn_align: 1,
            abi_key: "win64_pe",
        }
    }

    pub const fn i386_linux() -> Self {
        Self {
            isa_name: "i386",
            addr_width_bits: 32,
            endianness: Endianness::Little,
            min_insn_align: 1,
            abi_key: "sysv_i386",
        }
    }

    pub const fn i386_pe() -> Self {
        Self {
            isa_name: "i386",
            addr_width_bits: 32,
            endianness: Endianness::Little,
            min_insn_align: 1,
            abi_key: "win32_pe",
        }
    }

    pub const fn aarch64_linux() -> Self {
        Self {
            isa_name: "aarch64",
            addr_width_bits: 64,
            endianness: Endianness::Little,
            min_insn_align: 4,
            abi_key: "aapcs64",
        }
    }

    pub const fn riscv64_linux() -> Self {
        Self {
            isa_name: "riscv64",
            addr_width_bits: 64,
            endianness: Endianness::Little,
            min_insn_align: 2,
            abi_key: "rv64_lp64d",
        }
    }

    /// Canonical string tag folded into per-region cache keys so distinct guest ISAs,
    /// address widths, endianness, alignment, or ABIs never alias cached object files.
    pub fn cache_tag(&self) -> String {
        format!(
            "{}:w{}:{}:a{}:{}",
            self.isa_name,
            self.addr_width_bits,
            self.endianness.as_str(),
            self.min_insn_align,
            self.abi_key
        )
    }
}

impl Default for IsaProfile {
    fn default() -> Self {
        Self::x86_64_linux()
    }
}

/// A single bounded compilation unit emitted as its own native Cranelift function.
#[derive(Debug, Clone)]
pub struct CompilationRegion {
    /// Deterministic 0-based region identifier (`chimera_region_<id>`).
    pub id: usize,
    /// Indices into `Program::blocks` belonging to this region (in deterministic order).
    pub block_indices: Vec<usize>,
    /// Guest PCs that can be entered from outside this region (or `program.entry.pc`).
    pub entry_pcs: Vec<u64>,
    /// Deterministic 64-bit FNV-1a content hash of this region's IR structure.
    pub content_hash: u64,
}

/// Complete partitioning plan for a `Program`.
#[derive(Debug, Clone)]
pub struct RegionPlan {
    pub regions: Vec<CompilationRegion>,
    pub key_to_region: HashMap<Key, usize>,
    pub scc_count: usize,
    pub max_scc_size: usize,
    pub call_root_count: usize,
}

impl RegionPlan {
    /// Total number of regions in this plan.
    pub fn region_count(&self) -> usize {
        self.regions.len()
    }
}

/// Collect all direct control-flow successor keys of a block.
fn block_successors(blk: &Block) -> Vec<Key> {
    let mut out = Vec::new();
    match &blk.terminator {
        Terminator::Goto { target } => out.push(target.clone()),
        Terminator::Branch { yes, no, .. } => {
            out.push(yes.clone());
            out.push(no.clone());
        }
        Terminator::Call { target, .. } => {
            out.push(target.clone());
        }
        Terminator::DynamicCall {
            target,
            continuation,
            ..
        } => {
            out.push(target.clone());
            out.push(continuation.clone());
        }
        Terminator::Ret { target, .. } => {
            out.push(target.clone());
        }
        Terminator::Syscall { next, .. } => out.push(next.clone()),
        Terminator::IndirectCall {
            continuation,
            allowed,
            ..
        } => {
            out.push(continuation.clone());
            out.extend(allowed.iter().cloned());
        }
        Terminator::IndirectJump { allowed, .. } | Terminator::DynamicRet { allowed, .. } => {
            out.extend(allowed.iter().cloned());
        }
        Terminator::LinkCall { .. }
        | Terminator::LinkRet { .. }
        | Terminator::Exit { .. }
        | Terminator::GuestTrap
        | Terminator::UnimplementedTrap { .. } => {}
    }
    out
}

/// Iterative Tarjan's Strongly Connected Components algorithm (`O(V + E)`).
///
/// Iterative implementation prevents Rust stack overflow even on 1,000,000-block
/// linear chains. Returns SCCs in reverse topological order (sinks first).
pub fn tarjan_scc(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut index_counter: usize = 0;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    let mut dfs_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        dfs_stack.push((start, 0));

        while let Some((v, edge_i)) = dfs_stack.last_mut() {
            let v = *v;
            if *edge_i < adj[v].len() {
                let w = adj[v][*edge_i];
                *edge_i += 1;
                if indices[w] == usize::MAX {
                    indices[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    dfs_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v] = lowlink[v].min(indices[w]);
                }
            } else {
                dfs_stack.pop();
                if let Some(&(parent, _)) = dfs_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v]);
                }
                if lowlink[v] == indices[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    comp.sort_unstable();
                    sccs.push(comp);
                }
            }
        }
    }
    sccs
}

struct FnvFmtWriter(u64);

impl std::fmt::Write for FnvFmtWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let mut h = self.0;
        for &b in s.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.0 = h;
        Ok(())
    }
}

/// Deterministic full-content hash of all blocks in a region (keys, effects, operands,
/// and terminators) via zero-allocation streaming FNV-1a over canonical Debug representation.
fn hash_region(blocks: &[Block], indices: &[usize]) -> u64 {
    use std::fmt::Write as _;
    let mut w = FnvFmtWriter(0xcbf2_9ce4_8422_2325);
    for &idx in indices {
        let _ = write!(&mut w, "{:?}\0", &blocks[idx]);
    }
    w.0
}

/// Partition `program` into bounded compilation regions using Tarjan's SCC
/// and natural function/call-root boundaries.
///
/// If `max_blocks_per_region == 0` or `program.blocks.len() <= max_blocks_per_region`,
/// produces a single region containing all blocks.
pub fn partition_program(program: &Program, max_blocks_per_region: usize) -> RegionPlan {
    let n = program.blocks.len();
    if n == 0 {
        return RegionPlan {
            regions: Vec::new(),
            key_to_region: HashMap::new(),
            scc_count: 0,
            max_scc_size: 0,
            call_root_count: 0,
        };
    }

    let mut key_to_idx: HashMap<&Key, usize> = HashMap::with_capacity(n);
    for (i, blk) in program.blocks.iter().enumerate() {
        key_to_idx.insert(&blk.key, i);
    }

    // Group context-qualified blocks that share the same PC so they are never split across regions.
    let mut pc_groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, blk) in program.blocks.iter().enumerate() {
        pc_groups.entry(blk.key.pc).or_default().push(i);
    }

    // Identify natural function/call roots.
    let mut call_roots: HashSet<usize> = HashSet::new();
    if let Some(&entry_idx) = key_to_idx.get(&program.entry) {
        call_roots.insert(entry_idx);
    }
    for &init_pc in &program.init_array {
        let k = Key {
            pc: init_pc,
            context: Vec::new(),
        };
        if let Some(&idx) = key_to_idx.get(&k) {
            call_roots.insert(idx);
        }
    }
    for blk in &program.blocks {
        match &blk.terminator {
            Terminator::Call { target, .. } | Terminator::DynamicCall { target, .. } => {
                if let Some(&idx) = key_to_idx.get(target) {
                    call_roots.insert(idx);
                }
            }
            _ => {}
        }
    }

    // Fast path: single region when below budget or monolithic mode requested.
    if max_blocks_per_region == 0 || n <= max_blocks_per_region {
        let indices: Vec<usize> = (0..n).collect();
        let entry_pcs: Vec<u64> = program
            .blocks
            .iter()
            .filter(|b| b.key.context.is_empty())
            .map(|b| b.key.pc)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let content_hash = hash_region(&program.blocks, &indices);
        let mut key_to_region = HashMap::with_capacity(n);
        for blk in &program.blocks {
            key_to_region.insert(blk.key.clone(), 0);
        }
        return RegionPlan {
            regions: vec![CompilationRegion {
                id: 0,
                block_indices: indices,
                entry_pcs,
                content_hash,
            }],
            key_to_region,
            scc_count: 1,
            max_scc_size: n,
            call_root_count: call_roots.len(),
        };
    }

    // Build intra-procedural CFG edges (excluding direct Call -> target so functions
    // remain distinct SCCs, while keeping PC-sibling context blocks strongly connected).
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, blk) in program.blocks.iter().enumerate() {
        match &blk.terminator {
            Terminator::DynamicCall { continuation, .. } => {
                if let Some(&c_idx) = key_to_idx.get(continuation) {
                    adj[i].push(c_idx);
                }
            }
            Terminator::Call { .. } => {}
            _ => {
                for succ in block_successors(blk) {
                    if let Some(&s_idx) = key_to_idx.get(&succ) {
                        adj[i].push(s_idx);
                    }
                }
            }
        }
    }
    for group in pc_groups.values() {
        if group.len() > 1 {
            for w in group.windows(2) {
                adj[w[0]].push(w[1]);
                adj[w[1]].push(w[0]);
            }
        }
    }

    // Run iterative Tarjan's SCC and reverse so topological roots come first.
    let mut sccs = tarjan_scc(&adj);
    sccs.reverse();
    let scc_count = sccs.len();
    let max_scc_size = sccs.iter().map(Vec::len).max().unwrap_or(0);

    // Pack SCCs into bounded regions, splitting at call roots when non-empty and
    // chunking oversized SCCs so no region exceeds `max_blocks_per_region`.
    let mut raw_regions: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();

    for scc in sccs {
        let starts_at_call_root = scc.iter().any(|idx| call_roots.contains(idx));
        if starts_at_call_root && !current.is_empty() && current.len() >= max_blocks_per_region / 2
        {
            raw_regions.push(std::mem::take(&mut current));
        }

        if scc.len() > max_blocks_per_region {
            if !current.is_empty() {
                raw_regions.push(std::mem::take(&mut current));
            }
            let mut chunk: Vec<usize> = Vec::new();
            let mut seen_in_scc: HashSet<usize> = HashSet::new();
            for idx in scc {
                if !seen_in_scc.insert(idx) {
                    continue;
                }
                let pc = program.blocks[idx].key.pc;
                let siblings = &pc_groups[&pc];
                if !chunk.is_empty() && chunk.len() + siblings.len() > max_blocks_per_region {
                    raw_regions.push(std::mem::take(&mut chunk));
                }
                for &sib in siblings {
                    seen_in_scc.insert(sib);
                    chunk.push(sib);
                }
            }
            if !chunk.is_empty() {
                raw_regions.push(chunk);
            }
        } else {
            if !current.is_empty() && current.len() + scc.len() > max_blocks_per_region {
                raw_regions.push(std::mem::take(&mut current));
            }
            current.extend(scc);
        }
    }
    if !current.is_empty() {
        raw_regions.push(current);
    }

    let mut key_to_region: HashMap<Key, usize> = HashMap::with_capacity(n);
    let mut regions: Vec<CompilationRegion> = Vec::with_capacity(raw_regions.len());

    for (rid, mut block_indices) in raw_regions.into_iter().enumerate() {
        block_indices.sort_unstable();
        block_indices.dedup();
        let mut entry_pcs_set: BTreeSet<u64> = BTreeSet::new();
        for &idx in &block_indices {
            let blk = &program.blocks[idx];
            key_to_region.insert(blk.key.clone(), rid);
            if blk.key.context.is_empty() {
                entry_pcs_set.insert(blk.key.pc);
            }
        }
        let content_hash = hash_region(&program.blocks, &block_indices);
        regions.push(CompilationRegion {
            id: rid,
            block_indices,
            entry_pcs: entry_pcs_set.into_iter().collect(),
            content_hash,
        });
    }

    RegionPlan {
        regions,
        key_to_region,
        scc_count,
        max_scc_size,
        call_root_count: call_roots.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_ir::{Atom, RegDecl, Stack};

    fn make_chain_program(n: usize) -> Program {
        let mut blocks = Vec::with_capacity(n);
        for i in 0..n {
            let pc = 0x401000 + (i as u64) * 4;
            let term = if i + 1 < n {
                Terminator::Goto {
                    target: Key {
                        pc: pc + 4,
                        context: Vec::new(),
                    },
                }
            } else {
                Terminator::Exit {
                    status: Atom::int(0, 64),
                }
            };
            blocks.push(Block {
                key: Key {
                    pc,
                    context: Vec::new(),
                },
                effects: Vec::new(),
                terminator: term,
            });
        }
        Program {
            entry: Key {
                pc: 0x401000,
                context: Vec::new(),
            },
            registers: vec![RegDecl {
                name: "rax".into(),
                width: 64,
            }],
            initial_regs: Vec::new(),
            initial_flags: Vec::new(),
            vector_registers: Vec::new(),
            initial_vectors: Vec::new(),
            segments: Vec::new(),
            stack: Some(Stack {
                base: 0x7fff_f000_0000,
                size: 0x10000,
                initial: Vec::new(),
            }),
            blocks,
            linux_runtime: false,
            process_entry: None,
            permitted_dirs: Vec::new(),
            external_stubs: Vec::new(),
            guest_imports: Vec::new(),
            init_array: Vec::new(),
            initial_fs_base: 0,
            plugin_modules: vec![],
        }
    }

    #[test]
    fn tarjan_and_partition_handles_100k_blocks_without_stack_overflow() {
        let prog = make_chain_program(100_000);
        let plan = partition_program(&prog, 256);
        assert!(plan.region_count() >= 390 && plan.region_count() <= 400);
        assert_eq!(plan.key_to_region.len(), 100_000);
        assert_eq!(plan.scc_count, 100_000);
        assert_eq!(plan.max_scc_size, 1);
    }

    #[test]
    fn tarjan_keeps_loop_scc_intact() {
        let mut prog = make_chain_program(10);
        // Create a 4-block cycle: 2 -> 3 -> 4 -> 5 -> 2
        prog.blocks[5].terminator = Terminator::Branch {
            cond: Atom::bool(true),
            yes: Key {
                pc: 0x401000 + 2 * 4,
                context: Vec::new(),
            },
            no: Key {
                pc: 0x401000 + 6 * 4,
                context: Vec::new(),
            },
        };
        let plan = partition_program(&prog, 6);
        assert_eq!(plan.max_scc_size, 4);
        let r2 = plan.key_to_region[&Key {
            pc: 0x401000 + 2 * 4,
            context: Vec::new(),
        }];
        let r5 = plan.key_to_region[&Key {
            pc: 0x401000 + 5 * 4,
            context: Vec::new(),
        }];
        assert_eq!(r2, r5, "loop SCC must stay in the same region");
    }
}

/// Compact CFG node input for streaming two-pass region partitioning without materializing `Block`s.
#[derive(Debug, Clone)]
pub struct CfgNodeInfo {
    pub key: Key,
    pub successors: Vec<Key>,
    pub is_call_root: bool,
}

/// Deterministic full-content streaming FNV-1a hash of a region's lifted blocks.
pub fn hash_region_blocks(blocks: &[Block]) -> u64 {
    use std::fmt::Write as _;
    let mut w = FnvFmtWriter(0xcbf2_9ce4_8422_2325);
    for blk in blocks {
        let _ = write!(&mut w, "{blk:?}\0");
    }
    w.0
}

/// Partition a compact CFG index into bounded Tarjan-SCC compilation regions without holding
/// any `chimera_ir::Block` or `Effect` ASTs in memory.
pub fn partition_cfg_nodes(
    entry: &Key,
    init_array: &[u64],
    nodes: &[CfgNodeInfo],
    max_blocks_per_region: usize,
) -> RegionPlan {
    let n = nodes.len();
    if n == 0 {
        return RegionPlan {
            regions: Vec::new(),
            key_to_region: HashMap::new(),
            scc_count: 0,
            max_scc_size: 0,
            call_root_count: 0,
        };
    }

    let mut key_to_idx: HashMap<&Key, usize> = HashMap::with_capacity(n);
    for (i, node) in nodes.iter().enumerate() {
        key_to_idx.insert(&node.key, i);
    }

    let mut pc_groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, node) in nodes.iter().enumerate() {
        pc_groups.entry(node.key.pc).or_default().push(i);
    }

    let mut call_roots: HashSet<usize> = HashSet::new();
    if let Some(&entry_idx) = key_to_idx.get(entry) {
        call_roots.insert(entry_idx);
    }
    for &init_pc in init_array {
        let k = Key {
            pc: init_pc,
            context: Vec::new(),
        };
        if let Some(&idx) = key_to_idx.get(&k) {
            call_roots.insert(idx);
        }
    }
    for (i, node) in nodes.iter().enumerate() {
        if node.is_call_root {
            call_roots.insert(i);
        }
    }

    if max_blocks_per_region == 0 || n <= max_blocks_per_region {
        let indices: Vec<usize> = (0..n).collect();
        let entry_pcs: Vec<u64> = nodes
            .iter()
            .filter(|b| b.key.context.is_empty())
            .map(|b| b.key.pc)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut key_to_region = HashMap::with_capacity(n);
        for node in nodes {
            key_to_region.insert(node.key.clone(), 0);
        }
        return RegionPlan {
            regions: vec![CompilationRegion {
                id: 0,
                block_indices: indices,
                entry_pcs,
                content_hash: 0,
            }],
            key_to_region,
            scc_count: 1,
            max_scc_size: n,
            call_root_count: call_roots.len(),
        };
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, node) in nodes.iter().enumerate() {
        for succ in &node.successors {
            if let Some(&j) = key_to_idx.get(succ) {
                adj[i].push(j);
            }
        }
    }
    for group in pc_groups.values() {
        if group.len() > 1 {
            for w in group.windows(2) {
                adj[w[0]].push(w[1]);
                adj[w[1]].push(w[0]);
            }
        }
    }
    for edges in &mut adj {
        edges.sort_unstable();
        edges.dedup();
    }

    let sccs = tarjan_scc(&adj);
    let scc_count = sccs.len();
    let max_scc_size = sccs.iter().map(Vec::len).max().unwrap_or(0);

    // Pack SCCs in reverse (topological) order into bounded regions, splitting at call roots.
    let mut regions: Vec<CompilationRegion> = Vec::new();
    let mut cur_indices: Vec<usize> = Vec::new();
    let flush_region = |cur: &mut Vec<usize>, regions: &mut Vec<CompilationRegion>| {
        if cur.is_empty() {
            return;
        }
        cur.sort_unstable();
        cur.dedup();
        let entry_pcs: Vec<u64> = cur
            .iter()
            .filter_map(|&idx| {
                let k = &nodes[idx].key;
                if k.context.is_empty() {
                    Some(k.pc)
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let id = regions.len();
        regions.push(CompilationRegion {
            id,
            block_indices: std::mem::take(cur),
            entry_pcs,
            content_hash: 0,
        });
    };

    for scc in sccs.into_iter().rev() {
        let scc_has_root = scc.iter().any(|idx| call_roots.contains(idx));
        if !cur_indices.is_empty()
            && (cur_indices.len() + scc.len() > max_blocks_per_region
                || (scc_has_root && cur_indices.len() >= max_blocks_per_region / 2))
        {
            flush_region(&mut cur_indices, &mut regions);
        }
        cur_indices.extend(scc);
    }
    flush_region(&mut cur_indices, &mut regions);

    let mut key_to_region = HashMap::with_capacity(n);
    for r in &regions {
        for &idx in &r.block_indices {
            key_to_region.insert(nodes[idx].key.clone(), r.id);
        }
    }

    RegionPlan {
        regions,
        key_to_region,
        scc_count,
        max_scc_size,
        call_root_count: call_roots.len(),
    }
}

#[cfg(test)]
mod isa_profile_tests {
    use super::*;
    use crate::cranelift_backend::velocity_region_cache_key_for_isa;

    #[test]
    fn isa_profile_isolates_region_cache_keys() {
        let profiles = [
            IsaProfile::x86_64_linux(),
            IsaProfile::x86_64_pe(),
            IsaProfile::i386_linux(),
            IsaProfile::i386_pe(),
            IsaProfile::aarch64_linux(),
            IsaProfile::riscv64_linux(),
        ];
        let mut keys = std::collections::BTreeSet::new();
        for prof in &profiles {
            let k = velocity_region_cache_key_for_isa(
                prof,
                "aarch64-unknown-linux-musl",
                "speed",
                0,
                0xdead_beef_cafe_babe,
            );
            assert!(
                keys.insert(k.clone()),
                "duplicate region cache key {k} for ISA {}",
                prof.cache_tag()
            );
        }
        assert_eq!(keys.len(), profiles.len());
    }
}
