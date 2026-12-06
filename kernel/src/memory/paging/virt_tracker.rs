use alloc::sync::Arc;
use core::sync::atomic::AtomicUsize;
use crate::platform::{ActivePlatform, PagingPlatform};
use kernel_types::memory::{RangeAllocationError, RangeManager, RangeReservation};
use lazy_static::lazy_static;
use super::layout::align_up_to_base_page;

pub(crate) const MAX_PENDING_FREES: usize = 64;
pub(crate) static mut PENDING_FREES: [Option<(u64, u64)>; MAX_PENDING_FREES] =
    [None; MAX_PENDING_FREES];
pub(crate) static PENDING_FREE_COUNT: AtomicUsize = AtomicUsize::new(0);

lazy_static! {
    pub static ref KERNEL_RANGE_MANAGER: Arc<RangeManager> = Arc::new(RangeManager::new(
        <ActivePlatform as PagingPlatform>::KERNEL_RANGE_GEOMETRY,
    ));
}
pub fn reserve_auto_kernel_range(size: u64) -> Result<RangeReservation, RangeAllocationError> {
    let size = align_up_to_base_page(size).ok_or(RangeAllocationError::OutOfRange)?;
    KERNEL_RANGE_MANAGER.reserve_auto(size)
}

pub fn reserve_auto_kernel_range_aligned(
    size: u64,
    alignment: u64,
) -> Result<RangeReservation, RangeAllocationError> {
    let size = align_up_to_base_page(size).ok_or(RangeAllocationError::OutOfRange)?;
    KERNEL_RANGE_MANAGER.reserve_auto_aligned(size, alignment)
}

pub fn reserve_kernel_range(base: u64, size: u64) -> Result<RangeReservation, RangeAllocationError> {
    let size = align_up_to_base_page(size).ok_or(RangeAllocationError::OutOfRange)?;
    KERNEL_RANGE_MANAGER.reserve(base, size)
}
