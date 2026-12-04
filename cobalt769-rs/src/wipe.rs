//! Stack storage for secret intermediates.

use zeroize::{DefaultIsZeroes, Zeroize};

/// Owner of a secret array, cleared when dropped.
///
/// Unlike `Zeroizing<[T; M]>`, which clears an array element by element, the
/// drop here goes through the slice implementation of [`Zeroize`] and clears
/// the whole storage in one pass. The hot paths create several multi-kilobyte
/// buffers per operation, so the difference is measurable.
pub(crate) struct Wipe<T: DefaultIsZeroes, const M: usize>([T; M]);

impl<T: DefaultIsZeroes, const M: usize> Wipe<T, M> {
    pub(crate) fn new(x: [T; M]) -> Self {
        Self(x)
    }
}

impl<T: DefaultIsZeroes, const M: usize> std::ops::Deref for Wipe<T, M> {
    type Target = [T; M];

    fn deref(&self) -> &[T; M] {
        &self.0
    }
}

impl<T: DefaultIsZeroes, const M: usize> std::ops::DerefMut for Wipe<T, M> {
    fn deref_mut(&mut self) -> &mut [T; M] {
        &mut self.0
    }
}

impl<T: DefaultIsZeroes, const M: usize> Drop for Wipe<T, M> {
    fn drop(&mut self) {
        self.0[..].zeroize();
    }
}
