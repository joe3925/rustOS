use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::memory::RangeReservation;
use kernel_types::status::PageMapError;
use core::sync::atomic::{AtomicU64, Ordering};

use super::layout::{align_up, base_page_size, largest_mapping_size_for};
use super::map::{map_kernel_range, unmap_kernel_range_unchecked};
use super::virt_tracker::reserve_auto_kernel_range_aligned;

#[derive(Debug)]
pub struct KernelStack {
    reservation: RangeReservation,
    pub(crate) mapped_start: AtomicU64,
}

impl KernelStack {
    pub fn top(&self) -> VirtAddr {
        self.reservation.end()
    }

    pub fn into_permanent(self) -> VirtAddr {
        let top = self.top();
        core::mem::forget(self);
        top
    }
}

impl Drop for KernelStack {
    fn drop(&mut self) {
        let start = self.mapped_start.load(Ordering::Acquire);
        unsafe {
            unmap_kernel_range_unchecked(
                VirtAddr::new(start),
                self.reservation.end().as_u64() - start,
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StackSize {
    Tiny,
    Small,
    Medium,
    Large,
    #[default]
    Huge,
}

impl StackSize {
    #[inline]
    pub fn as_bytes(self) -> u64 {
        match self {
            Self::Tiny => 4 * 1024,
            Self::Small => 8 * 1024,
            Self::Medium => 16 * 1024,
            Self::Large => 64 * 1024,
            Self::Huge => 16 * 1024 * 1024,
        }
    }

    #[inline]
    pub fn total_size_with_guard(self) -> u64 {
        self.as_bytes() + base_page_size()
    }

    #[inline]
    pub fn required_alignment(self) -> u64 {
        largest_mapping_size_for(self.as_bytes(), None)
    }
}

pub fn kernel_stack_max_bytes() -> u64 {
    StackSize::Huge.as_bytes()
}

pub fn kernel_stack_reservation_bytes() -> u64 {
    kernel_stack_max_bytes() + base_page_size()
}

pub fn allocate_kernel_stack(size: StackSize) -> Result<KernelStack, PageMapError> {
    let max_stack = kernel_stack_max_bytes();
    let reserve_total = kernel_stack_reservation_bytes();

    let map_bytes = {
        let bytes = align_up(size.as_bytes(), base_page_size()).ok_or(PageMapError::NoMemory())?;
        bytes.min(max_stack)
    };

    let flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;

    let reservation = reserve_auto_kernel_range_aligned(
        reserve_total,
        largest_mapping_size_for(max_stack, None),
    )
    .map_err(|_| PageMapError::NoMemory())?;
    let stack_top = reservation.end();
    let map_start = VirtAddr::new(stack_top.as_u64() - map_bytes);

    unsafe { map_kernel_range(map_start, map_bytes, flags, false) }?;

    Ok(KernelStack {
        reservation,
        mapped_start: AtomicU64::new(map_start.as_u64()),
    })
}
