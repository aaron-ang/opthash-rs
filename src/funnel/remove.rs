//! Removals and the settling of counts and filter after deletes.

use core::hash::{BuildHasher, Hash};
use core::mem;
use core::ptr::NonNull;

use allocator_api2::alloc::Allocator;
use equivalent::Equivalent;

use super::FunnelTable;
use crate::capacity;
use crate::epoch::EpochTransition;
use crate::membership;
use crate::raw::arena::{ArenaSlots, SlotEntry};
use crate::raw::config::GROUP_SIZE;
use crate::raw::control::CTRL_TOMBSTONE;

impl<K, V, S, A> FunnelTable<K, V, S, A>
where
    K: Eq + Hash,
    S: BuildHasher,
    A: Allocator + Clone,
{
    /// Settles the counts after a bulk delete: a same-size cleanup if it
    /// left the table mostly tombstones, otherwise a filter refresh once
    /// departed keys pass its threshold. The cleanup rebuilds the filter
    /// too, so the two never stack.
    #[cold]
    #[inline(never)]
    pub(super) fn settle_after_deletes(&mut self) {
        self.settle_counts();
        if self.cleanup_is_due() {
            self.resize_with_transition(self.shape.n, EpochTransition::TombstoneCleanup);
        } else {
            self.refresh_stale_membership();
        }
    }

    /// [`Self::settle_after_deletes`] for a lone delete, which moves no
    /// entry: a tombstone stays until a placement takes its lane or a
    /// rebuild drops it. No lookup stops at a tombstone, so a run of deletes
    /// re-places no survivor that a later delete of the run removes.
    #[cold]
    #[inline(never)]
    pub(super) fn settle_after_delete(&mut self) {
        self.settle_counts();
        self.refresh_stale_membership();
    }

    fn refresh_stale_membership(&mut self) {
        if self.stale_membership > membership::refresh_deletes(self.shape.max_insertions) {
            self.refresh_membership();
            self.settle_counts();
        }
    }

    /// Whether a bulk delete leaves a cleanup due: the bound on the
    /// tombstones is past the cleanup threshold and a count of them
    /// confirms it. A count that leaves the cleanup off becomes the bound.
    ///
    /// A count reads every control byte, so the cleanup comes a group's
    /// share of the slots early: the deletes that then lie between two
    /// counts pay for a count at one group read each.
    fn cleanup_is_due(&mut self) -> bool {
        let threshold = capacity::tombstone_cleanup_threshold(self.shape.n);
        if self.refreshed_deletes.wrapping_add(self.stale_membership) <= threshold {
            return false;
        }
        // SAFETY: the storage holds `shape.slots` initialized control bytes,
        // and `&mut self` keeps writers out.
        let controls =
            unsafe { core::slice::from_raw_parts(self.storage.ctrl_ptr(), self.shape.slots) };
        let tombstones: usize = controls
            .iter()
            .map(|&control| usize::from(control == CTRL_TOMBSTONE))
            .sum();
        self.refreshed_deletes = tombstones.wrapping_sub(self.stale_membership);
        tombstones + self.shape.slots / GROUP_SIZE > threshold
    }

    /// The rest of a removal that [`TableBackend::take`](crate::map::TableBackend::take) does not
    /// finish itself, which is every call a removal makes. `unlinked` is the
    /// entry of a key already tombstoned and counted, whose count needs
    /// settling; `None` leaves the key to the walk past the head. Returns the
    /// removed entry, still initialized, for the caller to take.
    ///
    /// The caller reads the entry from what this returns, also when it
    /// passed that entry in, so it keeps nothing across the call.
    ///
    /// # Safety
    ///
    /// `unlinked`, if any, must be an initialized entry of this table whose
    /// control byte is a tombstone and whose delete is counted and reported
    /// as needing its count settled, with no other owner of its key and
    /// value.
    #[inline(never)]
    pub(super) unsafe fn finish_removal<Q>(
        &mut self,
        key: &Q,
        key_hash: u64,
        unlinked: Option<NonNull<SlotEntry<K, V>>>,
    ) -> Option<NonNull<SlotEntry<K, V>>>
    where
        Q: Equivalent<K> + ?Sized,
    {
        let (entry, settle) = if let Some(entry) = unlinked {
            (entry, true)
        } else {
            let levels = self.membership_gate(key_hash).levels();
            let slot = self.find_location_past_head(key, key_hash, levels)?;
            // SAFETY: the walk returns only occupied in-bounds slots, and
            // the data base is not null.
            let entry = unsafe {
                self.storage.mark_tombstone(slot);
                NonNull::new_unchecked(self.storage.slot_ptr(slot))
            };
            (entry, self.count_delete())
        };
        if settle {
            /// Drops the unlinked entry if settling unwinds, which a
            /// panicking hasher makes it do: nothing reaches the entry
            /// again once its control byte is a tombstone.
            struct DropOnUnwind<E>(NonNull<E>);
            impl<E> Drop for DropOnUnwind<E> {
                fn drop(&mut self) {
                    // SAFETY: the entry is initialized and out of the
                    // table's reach, and this runs only on unwind, when no
                    // caller takes it.
                    unsafe { self.0.as_ptr().drop_in_place() };
                }
            }
            let unwinding = DropOnUnwind(entry);
            // Settling a lone delete moves no entry and frees no arena, so
            // the entry stays readable where it is.
            self.settle_after_delete();
            mem::forget(unwinding);
        }
        Some(entry)
    }
}
