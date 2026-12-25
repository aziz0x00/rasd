//! Keeping what Rasd holds in memory small.

/// Makes all threads share one heap, and hands large buffers back as soon as they are freed.
/// Threads here allocate too little to get in each other's way. Call it before starting any.
pub fn keep_small() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only settings of the allocator change.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
        // Without this, the size that counts as large grows with what was freed before.
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 << 10);
    }
}

/// Gives freed memory back to the system.
pub fn release() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim may be called at any time.
    unsafe {
        libc::malloc_trim(0);
    }
}
