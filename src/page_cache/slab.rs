//! Page-aligned slab allocator for page-cache buffers.
//!
//! Each slot owns one page-aligned `Vec<PageData>` allocation, so mutable and
//! shared access go through ordinary Rust slices without aliasing tricks.
//! Slots are grouped under one slab identity: the owning cache's [`SlabPool`]
//! hands out free slots from the first partial group before allocating a new
//! group of [`SLAB_MAX_PAGES`] slots, and a group whose last buffer drops is
//! removed from the pool and freed.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::Deref;

use kernel_core::sync::SpinLock;

use super::PAGE;

#[repr(C, align(4096))]
struct PageData([u8; PAGE]);

/// Maximum slots grouped under one slab identity.
///
/// Each slot is a separate page-aligned allocation owned by one live
/// [`PageBuf`]. Grouping slots keeps the pool's reuse accounting and slab
/// identity stable without sharing a mutable buffer between buffers. A group
/// leaves the pool and releases its allocations when all its slots are free.
pub const SLAB_MAX_PAGES: usize = 4;

/// Marker that gives the slots of one slab group a shared identity.
struct Slab;

/// One page-aligned page slot allocation.
fn zeroed_page() -> Option<Vec<PageData>> {
    let mut page = Vec::new();
    page.try_reserve_exact(1).ok()?;
    page.push(PageData([0u8; PAGE]));
    Some(page)
}

/// Free slots belonging to one partially allocated slab group.
struct PartialSlab {
    slab: Arc<Slab>,
    free: Vec<Vec<PageData>>,
}

/// Slabs that currently have at least one free slot.
///
/// Each page cache owns one pool. Keeping the pool per cache bounds the heap
/// to the slabs backing that cache's live buffers: an evicted slot is reused
/// before a new slab group is allocated, and a slab whose last buffer drops
/// leaves the pool and returns its allocations to the heap.
pub struct SlabPool {
    slabs: SpinLock<Vec<PartialSlab>>,
}

impl SlabPool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            slabs: SpinLock::new(Vec::new()),
        })
    }

    /// Take a page buffer from a slab group with a free slot, or allocate a
    /// new group of [`SLAB_MAX_PAGES`] slots.
    pub fn take(self: &Arc<Self>) -> Option<PageBuf> {
        let mut slabs = self.slabs.lock();
        if let Some(front) = slabs.first_mut() {
            let data = front.free.pop()?;
            let slab = Arc::clone(&front.slab);
            let remove = front.free.is_empty();
            if remove {
                slabs.swap_remove(0);
            }
            return Some(PageBuf {
                data,
                slab,
                pool: Arc::downgrade(self),
            });
        }
        let slab = Arc::new(Slab);
        let mut slots: Vec<Vec<PageData>> = Vec::new();
        slots.try_reserve_exact(SLAB_MAX_PAGES).ok()?;
        for _ in 0..SLAB_MAX_PAGES {
            slots.push(zeroed_page()?);
        }
        let data = slots.pop()?;
        if !slots.is_empty() {
            slabs.try_reserve(1).ok()?;
            slabs.push(PartialSlab {
                slab: Arc::clone(&slab),
                free: slots,
            });
        }
        Some(PageBuf {
            data,
            slab,
            pool: Arc::downgrade(self),
        })
    }
}

/// One page-aligned page-cache buffer backed by a slab slot.
///
/// The kernel identity map turns the page address into the physical page
/// mapped into user page tables; the cache and the slab keep the buffer alive
/// while a pin exists. Dropping the last handle to a slot returns it to its
/// slab group so the slab pool reuses it for the next page.
pub struct PageBuf {
    data: Vec<PageData>,
    slab: Arc<Slab>,
    pool: Weak<SlabPool>,
}

impl Drop for PageBuf {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let data = core::mem::take(&mut self.data);
        let mut slabs = pool.slabs.lock();
        if let Some(index) = slabs
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.slab, &self.slab))
        {
            if slabs[index].free.try_reserve(1).is_err() {
                return;
            }
            slabs[index].free.push(data);
            if slabs[index].free.len() >= SLAB_MAX_PAGES {
                slabs.swap_remove(index);
            }
            return;
        }
        let mut free = Vec::new();
        if free.try_reserve_exact(SLAB_MAX_PAGES).is_err() {
            return;
        }
        free.push(data);
        if slabs.try_reserve(1).is_err() {
            return;
        }
        slabs.push(PartialSlab {
            slab: Arc::clone(&self.slab),
            free,
        });
    }
}

impl PageBuf {
    #[cfg(test)]
    pub fn new_zeroed() -> Option<Self> {
        Some(Self {
            data: zeroed_page()?,
            slab: Arc::new(Slab),
            pool: Weak::new(),
        })
    }

    /// Identity of the backing slab group (tests only).
    #[cfg(test)]
    pub fn slab_id(&self) -> usize {
        Arc::as_ptr(&self.slab) as usize
    }

    /// Immutable page bytes.
    pub fn as_slice(&self) -> &[u8] {
        match self.data.first() {
            Some(page) => &page.0,
            None => &[],
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match self.data.first_mut() {
            Some(page) => &mut page.0,
            None => &mut [],
        }
    }

    /// Physical address of the page under the identity map.
    pub fn physical_address(&self) -> u64 {
        self.data.first().map_or(0, |page| page.0.as_ptr() as u64)
    }
}

impl Deref for PageBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl core::fmt::Debug for PageBuf {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PageBuf")
            .field("physical_address", &self.physical_address())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_pool_reuses_freed_slots_and_releases_empty_slabs() {
        let pool = SlabPool::new();
        let mut buffers = Vec::new();
        for _ in 0..SLAB_MAX_PAGES {
            buffers.push(pool.take().expect("slab buffer"));
        }
        let slab = Arc::clone(&buffers[0].slab);
        assert!(
            buffers
                .iter()
                .all(|buffer| Arc::ptr_eq(&buffer.slab, &slab))
        );

        // A full slab is not pooled; the next allocation starts a second slab,
        // and dropping its only live slot releases it again.
        let extra = pool.take().expect("second slab");
        assert!(!Arc::ptr_eq(&extra.slab, &slab));
        let extra_weak = Arc::downgrade(&extra.slab);
        drop(extra);
        assert!(extra_weak.upgrade().is_none());

        // Freeing half of the first slab makes those slots reusable.
        let weak = Arc::downgrade(&slab);
        let first_half = buffers.split_off(SLAB_MAX_PAGES / 2);
        drop(first_half);
        let refill: Vec<PageBuf> = (0..SLAB_MAX_PAGES / 2)
            .map(|_| pool.take().expect("reused slot"))
            .collect();
        assert!(refill.iter().all(|buffer| Arc::ptr_eq(&buffer.slab, &slab)));

        drop(refill);
        drop(buffers);
        drop(slab);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn page_bufs_are_aligned_distinct_and_reused() {
        let pool = SlabPool::new();
        let first = pool.take().expect("first slot");
        let first_addr = first.physical_address();
        assert_eq!(first_addr as usize % PAGE, 0);
        assert!(first.as_slice().iter().all(|byte| *byte == 0));

        let second = pool.take().expect("second slot");
        let second_addr = second.physical_address();
        assert_eq!(second_addr as usize % PAGE, 0);
        assert_ne!(first_addr, second_addr);

        drop(first);
        let reused = pool.take().expect("reused slot");
        assert_eq!(reused.physical_address(), first_addr);
    }
}
