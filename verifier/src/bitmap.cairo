//! Bit utilities mirroring `BitmapLib.sol` (`popCount`) and the power-of-two
//! helpers used by node selection.

/// Hamming weight of a 256-bit value — number of set bits.
/// Equivalent to `BitmapLib.popCount`.
///
/// Uses Brian Kernighan's `x & (x - 1)` to clear the lowest set bit each step,
/// so the loop runs once per set bit instead of once per bit position — and
/// each step is an AND + subtraction instead of the costlier full-width divide.
pub fn pop_count(mut x: u256) -> u32 {
    let mut c: u32 = 0;
    while x != 0 {
        x = x & (x - 1);
        c += 1;
    }
    c
}

/// True when more than one bit of `x` is set: `x & (x - 1) != 0`, one step instead of a full
/// count. `x == 0` is handled apart because `x - 1` would underflow.
pub fn has_several_bits(x: u256) -> bool {
    x != 0 && (x & (x - 1)) != 0
}

/// Index of the single set bit of a non-zero `u128` that is a power of two, by halving: seven
/// steps for 128 bits.
pub fn single_bit_index(mut x: u128) -> u32 {
    let mut index: u32 = 0;
    if x >= 0x10000000000000000 {
        x = x / 0x10000000000000000;
        index += 64;
    }
    if x >= 0x100000000 {
        x = x / 0x100000000;
        index += 32;
    }
    if x >= 0x10000 {
        x = x / 0x10000;
        index += 16;
    }
    if x >= 0x100 {
        x = x / 0x100;
        index += 8;
    }
    if x >= 0x10 {
        x = x / 0x10;
        index += 4;
    }
    if x >= 0x4 {
        x = x / 0x4;
        index += 2;
    }
    if x >= 0x2 {
        index += 1;
    }
    index
}

/// Returns `2^n` as a `u256`. Caller must ensure `n < 256`.
///
/// Exponentiation by squaring: `O(log n)` multiplications rather than `n`.
pub fn two_pow(n: u32) -> u256 {
    let mut result: u256 = 1;
    let mut base: u256 = 2;
    let mut exp = n;
    while exp != 0 {
        if exp % 2 == 1 {
            result = result * base;
        }
        exp = exp / 2;
        // Skip the final squaring (would overflow u256 for the top bit of n).
        if exp != 0 {
            base = base * base;
        }
    }
    result
}
