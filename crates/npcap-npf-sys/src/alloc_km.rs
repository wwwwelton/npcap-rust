//! Non-paged pool allocator for `#![no_std]` Windows 11 kernel mode.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;

use crate::wdk::{ExAllocatePool2, ExFreePoolWithTag, NPF_ALLOC_TAG, POOL_FLAG_NON_PAGED};

pub struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return ptr::null_mut();
        }
        // Windows ExAllocatePool2 returns 16-byte aligned memory on x64 and zero-initializes it.
        if layout.align() <= 16 {
            unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, layout.size(), NPF_ALLOC_TAG) as *mut u8 }
        } else {
            // Over-allocate only if strict alignment > 16 is requested.
            let extra = layout.align();
            let total = match layout.size().checked_add(extra) {
                Some(n) => n,
                None => return ptr::null_mut(),
            };
            let raw = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, total, NPF_ALLOC_TAG) as usize };
            if raw == 0 {
                return ptr::null_mut();
            }
            let aligned = (raw + extra) & !(extra - 1);
            unsafe {
                ((aligned - core::mem::size_of::<usize>()) as *mut usize).write(raw);
            }
            aligned as *mut u8
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        if layout.align() <= 16 {
            unsafe { ExFreePoolWithTag(ptr.cast(), NPF_ALLOC_TAG) };
        } else {
            let raw = unsafe { ((ptr as usize - core::mem::size_of::<usize>()) as *const usize).read() };
            unsafe { ExFreePoolWithTag(raw as *mut _, NPF_ALLOC_TAG) };
        }
    }
}
