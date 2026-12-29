//! Bit utilities for the node bitmap.

/// Number of set bits.
///
/// Uses Brian Kernighan's `x & (x - 1)` to clear the lowest set bit each step, so the loop runs
/// once per set bit.
pub fn pop_count(mut x: u64) -> u32 {
    let mut c: u32 = 0;
    while x != 0 {
        x = x & (x - 1);
        c += 1;
    }
    c
}
