//! `try_reserve` returns `Err` when any allocation it makes fails, and leaves
//! the map as it was. The global allocator here refuses a chosen allocation
//! of the test thread, so storage a table takes from the global allocator
//! besides its allocator parameter is covered too.

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

use support::{Deterministic, ElasticHashMap, FunnelHashMap};

thread_local! {
    /// Allocations the thread makes before the global allocator refuses
    /// them all, or `None` while every allocation goes through.
    static REMAINING: Cell<Option<usize>> = const { Cell::new(None) };
}

struct RefusingAllocator;

// SAFETY: forwards every allocation it does not refuse to `System`, and a
// refusal is a null pointer, which `GlobalAlloc` allows.
unsafe impl GlobalAlloc for RefusingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let refuse = REMAINING
            .try_with(|remaining| match remaining.get() {
                Some(0) => true,
                Some(left) => {
                    remaining.set(Some(left - 1));
                    false
                }
                None => false,
            })
            .unwrap_or(false);
        if refuse {
            ptr::null_mut()
        } else {
            // SAFETY: the caller's layout, passed on unchanged.
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: every block handed out came from `System` with `layout`.
        unsafe { System.dealloc(block, layout) };
    }
}

#[global_allocator]
static GLOBAL: RefusingAllocator = RefusingAllocator;

/// Runs `operation` with the thread's allocations after the first `allowed`
/// refused, and returns its result with the allocations it made.
fn with_allocations<R>(allowed: usize, operation: impl FnOnce() -> R) -> (R, usize) {
    REMAINING.set(Some(allowed));
    let result = operation();
    let left = REMAINING.replace(None).expect("armed above");
    (result, allowed - left)
}

const LEN: usize = 1_024;
const ADDITIONAL: usize = 16_384;

macro_rules! failed_reserve_test {
    ($name:ident, $Map:ident) => {
        #[test]
        fn $name() {
            let filled = || {
                let mut map = $Map::<usize, usize>::with_capacity(LEN);
                for key in 0..LEN {
                    map.insert(key, !key);
                }
                map
            };
            let mut map = filled();
            let (reserved, allocations) =
                with_allocations(usize::MAX, || map.try_reserve(ADDITIONAL));
            assert_eq!(reserved, Ok(()));
            assert!(allocations > 0);
            for allowed in 0..allocations {
                let mut map = filled();
                let (reserved, _) = with_allocations(allowed, || map.try_reserve(ADDITIONAL));
                assert!(reserved.is_err(), "{allowed}");
                assert_eq!(map.len(), LEN);
                for key in 0..LEN {
                    assert_eq!(map.get(&key), Some(&!key));
                }
                assert_eq!(map.try_reserve(ADDITIONAL), Ok(()));
                assert_eq!(map.insert(LEN, 0), None);
                assert_eq!(map.len(), LEN + 1);
            }
        }
    };
}

failed_reserve_test!(
    elastic_try_reserve_fails_at_every_allocation,
    ElasticHashMap
);
failed_reserve_test!(funnel_try_reserve_fails_at_every_allocation, FunnelHashMap);
