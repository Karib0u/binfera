//! Function and compatibility block views, plus call indexes.
use super::*;

// codeblocks.py deletes a stale pointer before trying to decode its suffix.
// locmap resolves that deletion through the current location at the pointer's
// original start, so the overlapping opcode is removed instead. The stale
// suffix remains orphaned; revisiting it aborts block analysis.
pub(super) fn prepare_function_code(
    analysis: &mut Analysis,
    graph: &DirectFlowGraph,
    pointers: &mut super::super::pointers::Discovery,
    start: u64,
    block_starts_seen: &mut BTreeSet<u64>,
) -> Option<Result<u64, ()>> {
    let mut pending = vec![start];
    let mut done = BTreeSet::new();
    while let Some(mut address) = pending.pop() {
        if !done.insert(address) {
            continue;
        }
        let block_start = address;
        if instruction_location(analysis, address).is_some() {
            block_starts_seen.insert(address);
        }
        loop {
            let Some(location) = instruction_location(analysis, address) else {
                if let Some((pointer, end)) = pointers.pointer_location(analysis, address) {
                    if let Some(opcode) =
                        instruction_location(analysis, pointer).map(|insn| insn.address)
                    {
                        analysis.instructions.remove(&opcode);
                        pointers.remove_pointer_reference(pointer);
                        analysis.remove_code_xrefs_from(pointer);
                        analysis.diagnostics.push(RecoveryDiagnostic {
                            address,
                            message: format!(
                                "function {start:#x} has an overlapping pointer at {pointer:#x}"
                            ),
                        });
                        break;
                    }
                    if pointers.orphan_pointer(analysis, address) {
                        return Some(Err(()));
                    }
                    pointers.mark_code(pointer, end);
                    return Some(Ok(address));
                }
                break;
            };
            if analysis.image.decode_at_compat(address).is_err() {
                block_starts_seen.remove(&block_start);
                break;
            }
            let Some(next) = address.checked_add(location.bytes.len() as u64) else {
                break;
            };
            let branches: Vec<_> = graph
                .successors
                .get(&address)
                .into_iter()
                .flatten()
                .filter(|edge| edge.kind != EdgeKind::Fallthrough)
                .map(|edge| edge.target)
                .collect();
            pending.extend(branches.iter().copied());
            if matches!(
                location.flow,
                Flow::UnconditionalBranch | Flow::IndirectBranch | Flow::Return | Flow::Terminal
            ) || analysis.noreturn_calls.contains(&location.address)
            {
                break;
            }
            if !branches.is_empty() || analysis.code_xrefs.contains_key(&next) {
                pending.push(next);
                break;
            }
            address = next;
        }
    }
    None
}

pub(super) struct FlowIndex<'a> {
    instructions: FxHashMap<u64, &'a DecodedInstruction>,
    fallthrough_barriers: FxHashSet<u64>,
    code_xref_targets: FxHashSet<u64>,
}

impl<'a> FlowIndex<'a> {
    pub(super) fn new(analysis: &'a Analysis) -> Self {
        let mut instructions =
            FxHashMap::with_capacity_and_hasher(analysis.instructions.len(), FxBuildHasher);
        for (&address, insn) in &analysis.instructions {
            instructions.insert(address, insn);
        }
        let mut fallthrough_barriers = FxHashSet::with_hasher(FxBuildHasher);
        for (&address, kinds) in &analysis.seeds {
            if kinds.contains(&SeedKind::Unwind)
                || kinds.contains(&SeedKind::EhFrame)
                || kinds.contains(&SeedKind::ArmExidx)
                || kinds.contains(&SeedKind::Symbol)
                || kinds.contains(&SeedKind::MachoFunctionStarts)
            {
                fallthrough_barriers.insert(address);
            }
        }
        let mut code_xref_targets =
            FxHashSet::with_capacity_and_hasher(analysis.code_xrefs.len(), FxBuildHasher);
        code_xref_targets.extend(analysis.code_xrefs.keys().copied());
        Self {
            instructions,
            fallthrough_barriers,
            code_xref_targets,
        }
    }
}

#[inline]
fn get_insn<'a>(
    analysis: &'a Analysis,
    index: Option<&FlowIndex<'a>>,
    address: u64,
) -> Option<&'a DecodedInstruction> {
    if let Some(index) = index {
        index.instructions.get(&address).copied()
    } else {
        analysis.instructions.get(&address)
    }
}

#[inline]
fn is_fallthrough_barrier(
    analysis: &Analysis,
    index: Option<&FlowIndex<'_>>,
    address: u64,
) -> bool {
    if let Some(index) = index {
        index.fallthrough_barriers.contains(&address)
    } else {
        analysis.seeds.get(&address).is_some_and(|kinds| {
            kinds.contains(&SeedKind::Unwind)
                || kinds.contains(&SeedKind::EhFrame)
                || kinds.contains(&SeedKind::ArmExidx)
                || kinds.contains(&SeedKind::Symbol)
                || kinds.contains(&SeedKind::MachoFunctionStarts)
        })
    }
}

#[inline]
fn is_code_xref_target(analysis: &Analysis, index: Option<&FlowIndex<'_>>, address: u64) -> bool {
    if let Some(index) = index {
        index.code_xref_targets.contains(&address)
    } else {
        analysis.code_xrefs.contains_key(&address)
    }
}

#[inline]
fn controlling_instruction_fast<'a>(
    analysis: &'a Analysis,
    index: Option<&FlowIndex<'a>>,
    insn: &'a DecodedInstruction,
) -> &'a DecodedInstruction {
    if !matches!(
        analysis.image.architecture,
        Architecture::Mips | Architecture::MipsBe
    ) {
        return insn;
    }
    get_insn(analysis, index, insn.address.saturating_sub(4))
        .filter(|previous| {
            previous.risc().is_some_and(|r| r.delay) && previous.next_address == insn.address
        })
        .unwrap_or(insn)
}

#[inline]
fn native_terminator_fast(
    analysis: &Analysis,
    index: Option<&FlowIndex<'_>>,
    insn: &DecodedInstruction,
) -> bool {
    let control = controlling_instruction_fast(analysis, index, insn);
    if control.address != insn.address {
        is_block_terminator(control.flow) || analysis.noreturn_calls.contains(&control.address)
    } else if let Some(risc) = insn.risc() {
        risc.likely || (is_block_terminator(insn.flow) && !risc.delay)
    } else {
        is_block_terminator(insn.flow)
    }
}

#[inline]
fn is_suppressed_by_extra(
    analysis: &Analysis,
    index: Option<&FlowIndex<'_>>,
    insn: &DecodedInstruction,
    extra_noreturn: &FxHashSet<u64>,
) -> bool {
    if extra_noreturn.is_empty() {
        return false;
    }
    if insn.risc().is_some_and(|r| r.delay) {
        return false;
    }
    let control = controlling_instruction_fast(analysis, index, insn);
    control.flow == Flow::Call
        && control
            .direct_target
            .is_some_and(|target| target != insn.next_address && extra_noreturn.contains(&target))
}

fn collect_reachable_with(
    analysis: &Analysis,
    direct_flow: &DirectFlowGraph,
    index: Option<&FlowIndex<'_>>,
    start: u64,
    isolate_start: bool,
    extra_noreturn: &FxHashSet<u64>,
) -> Result<FxHashSet<u64>, RecoveryError> {
    let mut reachable = FxHashSet::with_hasher(FxBuildHasher);
    let mut pending = vec![start];
    let check_tail_jump = direct_flow.function_entries.len() > 1;
    let has_extra = !extra_noreturn.is_empty();
    while let Some(mut address) = pending.pop() {
        loop {
            if reachable.contains(&address) {
                break;
            }
            let Some(insn) = get_insn(analysis, index, address) else {
                break;
            };
            reachable.insert(address);
            if reachable.len() > MAX_INSNS_PER_FUNCTION {
                return Err(RecoveryError::Limit(format!(
                    "function {start:#x} exceeds {MAX_INSNS_PER_FUNCTION} instructions"
                )));
            }
            if isolate_start {
                break;
            }
            if has_extra && is_suppressed_by_extra(analysis, index, insn, extra_noreturn) {
                break;
            }
            let Some(edges) = direct_flow.successors.get(&address) else {
                break;
            };
            if edges.is_empty() {
                break;
            }
            let tail_jump = check_tail_jump
                && controlling_instruction_fast(analysis, index, insn).flow
                    == Flow::UnconditionalBranch;
            let mut next_inline: Option<u64> = None;
            for edge in edges {
                if tail_jump
                    && edge.target != start
                    && direct_flow.function_entries.contains(&edge.target)
                {
                    continue;
                }
                // A PE unwind, ELF exception-frame/symbol, or Mach-O function-start
                // entry is a linker-provided function start. Falling into it must not
                // merge two function scopes. Explicit branches may still share tails
                // or chained code.
                if edge.kind == EdgeKind::Fallthrough
                    && edge.target != start
                    && is_fallthrough_barrier(analysis, index, edge.target)
                {
                    continue;
                }
                if !reachable.contains(&edge.target) {
                    if next_inline.is_none() {
                        next_inline = Some(edge.target);
                    } else {
                        pending.push(edge.target);
                    }
                }
            }
            let Some(next_addr) = next_inline else {
                break;
            };
            address = next_addr;
        }
    }
    Ok(reachable)
}

struct NoreturnFlowEval<'a> {
    analysis: &'a Analysis,
    direct_flow: &'a DirectFlowGraph,
    index: &'a FlowIndex<'a>,
    seed: &'a BTreeSet<u64>,
    backend: RecoveryBackend,
}

impl<'a> NoreturnFlowEval<'a> {
    fn is_noreturn(
        &self,
        start: u64,
        reachable: &FxHashSet<u64>,
        extra_noreturn: &FxHashSet<u64>,
    ) -> bool {
        if let Some(slot) = import_thunk_location_from_flow(
            self.analysis,
            self.direct_flow,
            Some(self.index),
            start,
            reachable,
        ) {
            return self.seed.contains(&slot);
        }
        if self
            .analysis
            .instructions
            .range(start.saturating_sub(14)..start)
            .any(|(_, insn)| insn.next_address > start)
        {
            return false;
        }
        let has_extra = !extra_noreturn.is_empty();
        for &addr in reachable {
            let Some(insn) = get_insn(self.analysis, Some(self.index), addr) else {
                continue;
            };
            let suppressed_extra = has_extra
                && is_suppressed_by_extra(self.analysis, Some(self.index), insn, extra_noreturn);
            let has_internal_succ = !suppressed_extra
                && (self
                    .direct_flow
                    .successors
                    .get(&addr)
                    .into_iter()
                    .flatten()
                    .any(|edge| reachable.contains(&edge.target))
                    || (!native_terminator_fast(self.analysis, Some(self.index), insn)
                        && reachable.contains(&insn.next_address)));
            if has_internal_succ {
                continue;
            }
            let control = controlling_instruction_fast(self.analysis, Some(self.index), insn);
            if suppressed_extra || self.analysis.noreturn_calls.contains(&control.address) {
                continue;
            }
            if matches!(control.flow, Flow::Next | Flow::Call | Flow::IndirectCall)
                && insn.next_address != start
                && self
                    .analysis
                    .seeds
                    .get(&insn.next_address)
                    .is_some_and(|kinds| kinds.contains(&SeedKind::Unwind))
            {
                if self.backend == RecoveryBackend::Native
                    && ends_in_call_then_padding_in_flow(self.analysis, reachable, start, insn)
                {
                    continue;
                }
                return false;
            }
            if matches!(
                control.flow,
                Flow::Return
                    | Flow::UnconditionalBranch
                    | Flow::ConditionalBranch
                    | Flow::IndirectBranch
            ) {
                return false;
            }
        }
        true
    }
}

/// Compute the next no-return set directly from `DirectFlowGraph` without materializing
/// `Vec<BasicBlock>` or cloning instructions. Matches `noreturn::propagate` and propagates
/// multi-hop callers in memory so multi-level no-return chains converge in two flow passes
/// instead of re-running full discovery per hop.
pub(super) fn propagate_noreturn_from_flow(
    analysis: &Analysis,
    direct_flow: &DirectFlowGraph,
    index: &FlowIndex<'_>,
    function_starts: &BTreeSet<u64>,
    isolated_starts: &BTreeSet<u64>,
    seed: &BTreeSet<u64>,
    backend: RecoveryBackend,
) -> BTreeSet<u64> {
    let eval = NoreturnFlowEval {
        analysis,
        direct_flow,
        index,
        seed,
        backend,
    };
    let mut result = seed.clone();
    let mut extra_noreturn = FxHashSet::with_hasher(FxBuildHasher);
    let mut callers_of: FxHashMap<u64, Vec<u64>> = FxHashMap::with_hasher(FxBuildHasher);
    let mut newly_discovered = Vec::new();
    for &start in function_starts {
        if direct_flow.delayed_functions.contains(&start) {
            continue;
        }
        let Ok(reachable) = collect_reachable_with(
            analysis,
            direct_flow,
            Some(index),
            start,
            isolated_starts.contains(&start),
            &extra_noreturn,
        ) else {
            continue;
        };
        if eval.is_noreturn(start, &reachable, &extra_noreturn) {
            if result.insert(start) {
                newly_discovered.push(start);
            }
            continue;
        }
        for &addr in &reachable {
            let Some(insn) = get_insn(analysis, Some(index), addr) else {
                continue;
            };
            if insn.risc().is_some_and(|r| r.delay) {
                continue;
            }
            let control = controlling_instruction_fast(analysis, Some(index), insn);
            if control.flow == Flow::Call {
                if let Some(target) = control.direct_target {
                    if target != insn.next_address {
                        let callers = callers_of.entry(target).or_default();
                        if callers.last() != Some(&start) {
                            callers.push(start);
                        }
                    }
                }
            }
        }
    }

    let mut frontier: Vec<u64> = newly_discovered
        .into_iter()
        .filter(|addr| !direct_flow.known_noreturn.contains(addr))
        .collect();
    let mut waves = 0usize;
    while !frontier.is_empty() && waves < 16 {
        waves += 1;
        for &nr in &frontier {
            extra_noreturn.insert(nr);
        }
        let mut candidates = FxHashSet::with_hasher(FxBuildHasher);
        for nr in frontier.drain(..) {
            if let Some(callers) = callers_of.get(&nr) {
                for &caller in callers {
                    if !result.contains(&caller) {
                        candidates.insert(caller);
                    }
                }
            }
        }
        let mut sorted_candidates: Vec<u64> = candidates.into_iter().collect();
        sorted_candidates.sort_unstable();
        for start in sorted_candidates {
            let Ok(reachable) = collect_reachable_with(
                analysis,
                direct_flow,
                Some(index),
                start,
                isolated_starts.contains(&start),
                &extra_noreturn,
            ) else {
                continue;
            };
            if eval.is_noreturn(start, &reachable, &extra_noreturn) && result.insert(start) {
                frontier.push(start);
            }
        }
    }
    result
}

fn import_thunk_location_from_flow(
    analysis: &Analysis,
    direct_flow: &DirectFlowGraph,
    index: Option<&FlowIndex<'_>>,
    start: u64,
    reachable: &FxHashSet<u64>,
) -> Option<u64> {
    let entry = get_insn(analysis, index, start)?;
    let plt_jump = (analysis.image.format == ImageFormat::Elf
        && analysis
            .image
            .elf_plt_ranges
            .iter()
            .any(|&(lo, hi)| lo <= start && start < hi))
    .then(|| {
        // Single-block PLT stub: walk straight forward from `start` until its terminator.
        let mut cur = start;
        let mut visited = 0usize;
        loop {
            let insn = get_insn(analysis, index, cur)?;
            visited += 1;
            if native_terminator_fast(analysis, index, insn)
                || !reachable.contains(&insn.next_address)
            {
                let has_succ = direct_flow
                    .successors
                    .get(&cur)
                    .into_iter()
                    .flatten()
                    .any(|edge| reachable.contains(&edge.target));
                return (!has_succ
                    && visited == reachable.len()
                    && insn.flow == Flow::IndirectBranch)
                    .then_some(insn);
            }
            if is_code_xref_target(analysis, index, insn.next_address) {
                return None;
            }
            cur = insn.next_address;
        }
    })
    .flatten();
    let insn = plt_jump.unwrap_or(entry);
    let target = if matches!(insn.flow, Flow::IndirectCall | Flow::IndirectBranch) {
        memory_target(insn)?
    } else {
        let second = get_insn(analysis, index, insn.next_address)?;
        decoder::aarch64_plt_got_target(insn, second)?
    };
    analysis
        .image
        .import_locations
        .contains_key(&target)
        .then_some(target)
}

fn ends_in_call_then_padding_in_flow(
    analysis: &Analysis,
    reachable: &FxHashSet<u64>,
    start: u64,
    last: &DecodedInstruction,
) -> bool {
    if !matches!(
        analysis.image.architecture,
        Architecture::X86 | Architecture::X64
    ) {
        return false;
    }
    let mut cur = last;
    loop {
        if !noreturn::is_x86_padding(cur) {
            return matches!(cur.flow, Flow::Call | Flow::IndirectCall);
        }
        if cur.address == start || analysis.code_xrefs.contains_key(&cur.address) {
            return false;
        }
        let prev = analysis
            .instructions
            .range(cur.address.saturating_sub(15)..cur.address)
            .rfind(|(addr, insn)| {
                reachable.contains(addr)
                    && insn.next_address == cur.address
                    && !native_terminator(analysis, insn)
            })
            .map(|(_, insn)| insn);
        let Some(prev) = prev else {
            return false;
        };
        cur = prev;
    }
}

pub(super) fn build_function_view(
    analysis: &Analysis,
    direct_flow: &DirectFlowGraph,
    start: u64,
    isolate_start: bool,
) -> Result<Function, RecoveryError> {
    build_function_view_indexed(analysis, direct_flow, None, start, isolate_start)
}

pub(super) fn build_function_view_indexed(
    analysis: &Analysis,
    direct_flow: &DirectFlowGraph,
    index: Option<&FlowIndex<'_>>,
    start: u64,
    isolate_start: bool,
) -> Result<Function, RecoveryError> {
    if direct_flow.compatibility {
        return build_compatibility_view(analysis, direct_flow, start);
    }
    let empty = FxHashSet::with_hasher(FxBuildHasher);
    let reachable =
        collect_reachable_with(analysis, direct_flow, index, start, isolate_start, &empty)?;

    let mut block_starts = BTreeSet::from([start]);
    // Intersect from the smaller side so small functions do not scan every
    // code-reference target in the image. Both paths retain address order.
    if reachable.len() < analysis.code_xrefs.len() {
        block_starts.extend(
            reachable
                .iter()
                .filter(|address| is_code_xref_target(analysis, index, **address))
                .copied(),
        );
    } else {
        block_starts.extend(
            analysis
                .code_xrefs
                .keys()
                .filter(|address| reachable.contains(address))
                .copied(),
        );
    }
    for &address in &reachable {
        let Some(insn) = get_insn(analysis, index, address) else {
            continue;
        };
        if native_terminator_fast(analysis, index, insn) {
            block_starts.extend(
                direct_flow
                    .successors
                    .get(&address)
                    .into_iter()
                    .flatten()
                    .filter(|edge| reachable.contains(&edge.target))
                    .map(|edge| edge.target),
            );
        }
    }

    let mut blocks = Vec::new();
    for &block_start in &block_starts {
        if !reachable.contains(&block_start) {
            continue;
        }
        let mut insns = Vec::new();
        let mut address = block_start;
        let succs = loop {
            let Some(insn) = get_insn(analysis, index, address) else {
                break Vec::new();
            };
            insns.push(insn.clone());
            let edges: Vec<Edge> = direct_flow
                .successors
                .get(&address)
                .into_iter()
                .flatten()
                .filter(|edge| reachable.contains(&edge.target))
                .copied()
                .collect();
            if native_terminator_fast(analysis, index, insn) {
                break edges;
            }
            let next = insn.next_address;
            if next != block_start && block_starts.contains(&next) {
                break vec![Edge {
                    target: next,
                    kind: EdgeKind::Fallthrough,
                }];
            }
            if !reachable.contains(&next) {
                break Vec::new();
            }
            address = next;
        };
        // Views hold a copy of every instruction, so growth slack adds up on large images.
        insns.shrink_to_fit();
        blocks.push(BasicBlock {
            addr: block_start,
            insns,
            succs,
        });
    }
    blocks.sort_by_key(|block| block.addr);
    Ok(Function {
        addr: start,
        blocks,
    })
}

pub(super) fn split_adjacent_tables(
    analysis: &mut Analysis,
    graph: &mut DirectFlowGraph,
    branch: &DecodedInstruction,
    targets: &[u64],
) {
    let (Some(base), Some(first)) = (branch.memory_target, targets.first()) else {
        return;
    };
    // makeJumpTable splits a previous table when this table's first arm
    // already has a reference from an earlier indexed dispatch.
    let previous: Vec<_> = analysis
        .code_xrefs
        .get(first)
        .into_iter()
        .flatten()
        .filter_map(|source| analysis.instructions.get(source))
        .filter(|insn| {
            insn.address != branch.address
                && insn.flow == Flow::IndirectBranch
                && insn.x86_instruction().memory_index() != iced_x86::Register::None
                && insn.memory_target.is_some_and(|previous| previous < base)
        })
        .map(|insn| insn.address)
        .collect();
    if previous.is_empty() {
        return;
    }
    let affected: Vec<_> = graph
        .completed_functions
        .iter()
        .filter(|(_, function)| {
            function.blocks.iter().any(|block| {
                block
                    .insns
                    .iter()
                    .any(|insn| previous.contains(&insn.address))
            })
        })
        .map(|(&address, _)| address)
        .collect();
    for source in previous {
        if let Some(edges) = graph.successors.get_mut(&source) {
            edges.retain(|edge| !targets.contains(&edge.target));
        }
        for target in targets {
            analysis.remove_code_xref(source, *target);
        }
    }
    // splitJumpTable removes the former owner's case blocks. Refresh scopes
    // whose dispatch edges changed so they no longer retain those arms.
    for target in targets {
        let owner = graph
            .completed_functions
            .iter()
            .filter(|(_, function)| function.blocks.iter().any(|block| block.addr == *target))
            .max_by_key(|(address, _)| analysis.function_order.get(address).copied().unwrap_or(0))
            .map(|(&address, _)| address);
        if let Some(function) = owner.and_then(|owner| graph.completed_functions.get_mut(&owner)) {
            function.blocks.retain(|block| block.addr != *target);
        }
    }
    for address in affected {
        match build_function_view(analysis, graph, address, false) {
            Ok(function) => {
                graph.completed_functions.insert(address, function);
            }
            Err(error) => analysis.diagnostics.push(RecoveryDiagnostic {
                address,
                message: format!("could not rebuild function after splitting its table: {error}"),
            }),
        }
    }
}

pub(super) fn instruction_location(
    analysis: &Analysis,
    address: u64,
) -> Option<&DecodedInstruction> {
    // VivWorkspace.locmap overwrites each covered byte when a later opcode
    // overlaps an earlier one. A location can start at most fourteen bytes
    // before this address because x86 instructions are at most fifteen bytes.
    analysis
        .instructions
        .range(address.saturating_sub(14)..=address)
        .filter(|(_, insn)| address < insn.next_address)
        .max_by_key(|(start, _)| analysis.instruction_order.get(start).copied().unwrap_or(0))
        .map(|(_, insn)| insn)
}

/// Vivisect 1.3.2 generic/codeblocks.py advances by the existing location's
/// size, even when a branch enters its interior. viv_utils.BasicBlock then
/// decodes the resulting byte interval independently of those locations.
pub(super) fn build_compatibility_view(
    analysis: &Analysis,
    graph: &DirectFlowGraph,
    start: u64,
) -> Result<Function, RecoveryError> {
    let mut pending = vec![start];
    let mut done = BTreeSet::new();
    let mut blocks = Vec::new();
    let mut count = 0usize;
    while let Some(block_start) = pending.pop() {
        if !done.insert(block_start) {
            continue;
        }
        let mut address = block_start;
        let mut succs = Vec::new();
        while let Some(location) = instruction_location(analysis, address) {
            count += 1;
            if count > MAX_INSNS_PER_FUNCTION {
                return Err(RecoveryError::Limit(format!(
                    "function {start:#x} exceeds {MAX_INSNS_PER_FUNCTION} instructions"
                )));
            }
            if !analysis.instructions.contains_key(&address)
                && analysis.image.decode_at_compat(address).is_err()
            {
                // A decoder exception leaves blocks[start] at zero upstream.
                // Only an existing block survives a failed reanalysis.
                address = graph
                    .completed_functions
                    .get(&start)
                    .and_then(|function| {
                        function
                            .blocks
                            .iter()
                            .find(|block| block.addr == block_start)
                    })
                    .and_then(|block| block.insns.last())
                    .map_or(block_start, |last| last.next_address);
                break;
            }
            let Some(next) = address.checked_add(location.bytes.len() as u64) else {
                break;
            };
            let edges = graph.successors.get(&address);
            let branches: Vec<_> = edges
                .into_iter()
                .flatten()
                .filter(|edge| edge.kind != EdgeKind::Fallthrough)
                .copied()
                .collect();
            pending.extend(branches.iter().map(|edge| edge.target));
            let nofall = matches!(
                location.flow,
                Flow::UnconditionalBranch | Flow::IndirectBranch | Flow::Return | Flow::Terminal
            ) || analysis.noreturn_calls.contains(&location.address);
            address = next;
            if nofall {
                succs = branches;
                break;
            }
            // vivisect/analysis/generic/codeblocks.py follows fallthrough
            // across other function entries, including PE unwind roots.
            // Unwind metadata seeds discovery but is not a flow barrier.
            if !branches.is_empty() || analysis.code_xrefs.contains_key(&next) {
                succs = branches;
                succs.push(Edge {
                    target: next,
                    kind: EdgeKind::Fallthrough,
                });
                pending.push(next);
                break;
            }
        }
        let mut insns = Vec::new();
        let mut cursor = block_start;
        while cursor < address {
            let decoded = analysis
                .instructions
                .get(&cursor)
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| analysis.image.decode_at_compat(cursor));
            let Ok(insn) = decoded else {
                break;
            };
            cursor = insn.next_address;
            insns.push(insn);
        }
        if !insns.is_empty() {
            insns.shrink_to_fit();
            blocks.push(BasicBlock {
                addr: block_start,
                insns,
                succs,
            });
        }
    }
    blocks.sort_by_key(|block| block.addr);
    Ok(Function {
        addr: start,
        blocks,
    })
}

pub(crate) fn controlling_instruction<'a>(
    analysis: &'a Analysis,
    insn: &'a DecodedInstruction,
) -> &'a DecodedInstruction {
    controlling_instruction_fast(analysis, None, insn)
}

fn native_terminator(analysis: &Analysis, insn: &DecodedInstruction) -> bool {
    native_terminator_fast(analysis, None, insn)
}

pub(super) fn is_block_terminator(flow: Flow) -> bool {
    !matches!(flow, Flow::Next | Flow::Call | Flow::IndirectCall)
}

pub(super) fn rebuild_call_indexes(analysis: &mut Analysis) {
    let mut callers = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut callees = BTreeMap::<u64, BTreeSet<u64>>::new();
    for (&function_address, function) in &analysis.functions {
        let mut seen = FxHashSet::with_hasher(FxBuildHasher);
        for insn in function.blocks.iter().flat_map(|block| &block.insns) {
            if !seen.insert(insn.address) || insn.flow != Flow::Call {
                continue;
            }
            let Some(target) = insn.direct_target else {
                continue;
            };
            callees.entry(function_address).or_default().insert(target);
            callers.entry(target).or_default().insert(function_address);
        }
    }
    analysis.callers = callers;
    analysis.callees = callees;
}
