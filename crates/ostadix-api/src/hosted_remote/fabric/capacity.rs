//! Shared logical execution slots. Permits are not CPU or memory isolation.
use anyhow::{bail, Result};
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};

#[derive(Clone, Debug)]
pub(crate) struct ExecutionSlots(Arc<SlotState>);
#[derive(Debug)]
struct SlotState {
    total: u32,
    used: AtomicU32,
}
#[derive(Debug)]
pub(crate) struct ExecutionPermit(ExecutionSlots);

impl ExecutionSlots {
    pub(crate) fn new(total: u32) -> Result<Self> {
        if total == 0 {
            bail!("execution slot capacity must be nonzero");
        }
        Ok(Self(Arc::new(SlotState {
            total,
            used: AtomicU32::new(0),
        })))
    }
    pub(crate) fn total(&self) -> u32 {
        self.0.total
    }
    pub(crate) fn free(&self) -> u32 {
        self.0
            .total
            .saturating_sub(self.0.used.load(Ordering::Acquire))
    }
    pub(crate) fn reserve(&self) -> Option<ExecutionPermit> {
        self.0
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < self.0.total {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .ok()?;
        Some(ExecutionPermit(self.clone()))
    }
}
impl Drop for ExecutionPermit {
    fn drop(&mut self) {
        self.0 .0.used.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_clients_cannot_claim_the_same_final_slot() {
        let slots = ExecutionSlots::new(1).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let handles = (0..8)
            .map(|_| {
                let slots = slots.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let permit = slots.reserve();
                    barrier.wait();
                    permit
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        barrier.wait();
        let permits = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(permits.len(), 1);
        assert_eq!(slots.free(), 0);
        drop(permits);
        assert_eq!(slots.free(), 1);
    }
    #[test]
    fn permits_release_on_error_without_resetting_other_reservations() {
        let slots = ExecutionSlots::new(2).unwrap();
        let a = slots.reserve().unwrap();
        let b = slots.reserve().unwrap();
        assert!(slots.reserve().is_none());
        drop(a);
        assert_eq!(slots.free(), 1);
        drop(b);
        assert_eq!(slots.free(), 2);
        assert!(ExecutionSlots::new(0).is_err());
    }
}
