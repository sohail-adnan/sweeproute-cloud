//! Watcher scan planning (C22.E3/E6): pure segment arithmetic.

use super::{
    CREATION_LOOKBACK_BLOCKS, MAX_LOG_BLOCKS, MAX_SCAN_BLOCKS_PER_RUN, REORG_OVERLAP_BLOCKS,
};

pub(super) struct BlockRanges {
    next_start: Option<u64>,
    latest: u64,
}

impl Iterator for BlockRanges {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.next_start?;
        if start > self.latest {
            self.next_start = None;
            return None;
        }
        let end = start.saturating_add(MAX_LOG_BLOCKS - 1).min(self.latest);
        self.next_start = if end < self.latest {
            Some(end + 1)
        } else {
            None
        };
        Some((start, end))
    }
}

pub(super) fn scan_ranges(from: u64, to: u64) -> BlockRanges {
    BlockRanges {
        next_start: (from <= to).then_some(from),
        latest: to,
    }
}

pub(super) fn scan_start(next_block: Option<u64>, latest_block: u64) -> u64 {
    let recent_start = latest_block.saturating_sub(REORG_OVERLAP_BLOCKS);
    next_block
        .map(|next| next.saturating_sub(REORG_OVERLAP_BLOCKS).min(recent_start))
        .unwrap_or(recent_start)
}

/// Scan start honouring invoice creation lookback (C22.E3). Lookback is
/// per pending invoice: any pending invoice whose creation block the
/// cursor has not yet passed (allowing cursor == created + 1, landed
/// before the row was inserted), or that was created within the last
/// lookback window of blocks, contributes `created - lookback`, and
/// the scan starts at the minimum contribution. An old pending invoice
/// therefore never disables lookback for a new one. A stale cursor far
/// behind the minimum contribution jumps straight to it instead of
/// rescanning the whole stale gap at the bounded per-run rate; safe
/// because contributions only come from pending invoices.
pub(super) fn scan_start_with_creation(
    next_block: Option<u64>,
    latest_block: u64,
    pending_created_blocks: &[u64],
) -> u64 {
    let base = scan_start(next_block, latest_block);
    // Caller passes only pending invoices whose one-time lookback has
    // not yet run (watcher_lookback_done = 0), so age never expires it
    // and a completed lookback never traps the watcher rescanning.
    let candidate = pending_created_blocks
        .iter()
        .map(|created| created.saturating_sub(CREATION_LOOKBACK_BLOCKS))
        .min();
    match candidate {
        None => base,
        Some(candidate) => match next_block {
            None => base.min(candidate),
            Some(next) if next <= candidate => candidate,
            Some(_) => base.min(candidate),
        },
    }
}

/// Segment plan (C22.E6): the recent cursor segment always scans
/// before any old creation-lookback segment, so a new payment confirms
/// even when lookback ranges fail. Lookback resumes from persisted
/// per-invoice progress instead of restarting 5,000 blocks back.
/// Pending entries are (created_block, lookback_next_block).
pub(super) fn plan_scan_segments(
    next_block: Option<u64>,
    latest_block: u64,
    pending: &[(u64, Option<u64>)],
) -> Vec<(u64, u64)> {
    let recent_start = scan_start(next_block, latest_block);
    let created: Vec<u64> = pending.iter().map(|(created, _)| *created).collect();
    let from_block = scan_start_with_creation(next_block, latest_block, &created);
    if from_block >= recent_start {
        return vec![(
            from_block,
            latest_block.min(from_block.saturating_add(MAX_SCAN_BLOCKS_PER_RUN - 1)),
        )];
    }
    let mut segments = vec![(
        recent_start,
        latest_block.min(recent_start.saturating_add(MAX_SCAN_BLOCKS_PER_RUN - 1)),
    )];
    let lookback_start = pending
        .iter()
        .map(|(created, next)| {
            let candidate = created.saturating_sub(CREATION_LOOKBACK_BLOCKS);
            next.map_or(candidate, |next| next.max(candidate))
        })
        .min()
        .unwrap_or(from_block);
    if lookback_start < recent_start {
        segments.push((
            lookback_start,
            (recent_start - 1).min(lookback_start.saturating_add(MAX_SCAN_BLOCKS_PER_RUN - 1)),
        ));
    }
    segments
}
