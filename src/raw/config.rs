/// Portable SWAR and NEON groups fit eight control bytes in one `u64` mask.
#[cfg(any(opthash_scalar_group, opthash_neon_group))]
pub(crate) const GROUP_SIZE: usize = 8;
/// SSE scans sixteen control bytes at a time.
#[cfg(opthash_x86_16_group)]
pub(crate) const GROUP_SIZE: usize = 16;
/// Lanes of a narrow group, the same on every target: the control bytes a
/// narrow scan of [`simd`](super::simd) reads.
pub(crate) const NARROW_GROUP_SIZE: usize = 8;
/// Align arena allocations so memset can use cache-line fast paths.
pub(crate) const CACHE_LINE: usize = 64;
/// Slots a map allocates when it first grows from empty.
pub(crate) const INITIAL_CAPACITY: usize = 16;
