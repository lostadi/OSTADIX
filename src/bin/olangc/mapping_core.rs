//! The native CLI and emitted WebAssembly pass use this same lowering.
//! Records are [kind, file offset, length]. The sealed CPU adapter emits 1
//! after a synchronous copy and 2 for a pointer that can escape a transfer.
//! Hints change residency only. They never unmap, edit or invalidate storage.
pub const MAX_EVENTS: usize = 4096;
pub const MAX_PAGES: usize = 131072;
const COPIED: u32 = 1;
const BORROWED: u32 = 2;
const BLOCK: u32 = u32::MAX;
const WHOLE: u32 = 1 << 31;

pub fn derive(
    file: u32,
    page: u32,
    uses: &[[u32; 3]],
    state: &mut [u32],
    scratch: &mut [u32],
    out: &mut [[u32; 3]],
) -> Result<usize, &'static str> {
    if file == 0 || !page.is_power_of_two() || !(4096..=65536).contains(&page) {
        return Err("unsupported file or page size");
    }
    let n = (file / page) as usize;
    if n > MAX_PAGES
        || uses.is_empty()
        || uses.len() > MAX_EVENTS
        || state.len() < n
        || scratch.len() < uses.len()
        || out.len() < n
    {
        return Err("invalid or excessive trace dimensions");
    }
    let state = &mut state[..n];
    let ord = &mut scratch[..uses.len()];
    state.fill(0);
    // Record the final synchronous transfer at page granularity. A borrow
    // anywhere in the trace dominates all copies, including duplicates.
    for (i, &[kind, off, len]) in uses.iter().enumerate() {
        let end = off.checked_add(len).ok_or("range overflow")?;
        if !matches!(kind, COPIED | BORROWED) || len == 0 || end > file {
            return Err("unknown access or invalid model extent");
        }
        ord[i] = i as u32;
        for slot in &mut state[(off / page) as usize..(end.div_ceil(page) as usize).min(n)] {
            if kind == BORROWED {
                *slot = BLOCK;
            } else if *slot != BLOCK {
                *slot = i as u32 + 1;
            }
        }
    }
    // Union only the recorded copy sources. Never round outwards over a
    // gap, model header, padding, unrelated bytes or a partial final page.
    ord.sort_unstable_by_key(|&i| uses[i as usize][1]);
    let mut span: Option<(u32, u32)> = None;
    let mut cover = |lo: u32, hi: u32| {
        let start = lo.div_ceil(page) as usize;
        let end = (hi / page) as usize;
        if start < end {
            for slot in &mut state[start..end] {
                *slot |= WHOLE;
            }
        }
    };
    for &i in ord.iter() {
        let [k, s, len] = uses[i as usize];
        if k != COPIED {
            continue;
        }
        span = Some(match span {
            Some((lo, hi)) if s <= hi => (lo, hi.max(s + len)),
            Some((lo, hi)) => {
                cover(lo, hi);
                (s, s + len)
            }
            None => (s, s + len),
        });
    }
    if let Some((lo, hi)) = span {
        cover(lo, hi);
    }
    // Fuse contiguous whole pages at the same earliest legal boundary.
    let mut count = 0;
    let mut p = 0;
    while p < n {
        let word = state[p];
        if word == BLOCK || word & WHOLE == 0 {
            p += 1;
            continue;
        }
        let first = p;
        while p < n && state[p] == word {
            p += 1;
        }
        out[count] = [
            (word & !WHOLE) - 1,
            (first as u32) * page,
            ((p - first) as u32) * page,
        ];
        count += 1;
    }
    out[..count].sort_unstable();
    Ok(count)
}
