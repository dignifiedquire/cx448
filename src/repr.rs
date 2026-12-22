//! The byte representation the `ff` and `group` traits ask for.

/// A byte array of length `N` that implements [`Default`], as the byte representations of
/// the `ff` and `group` traits must.
///
/// Arrays longer than 32 bytes do not implement [`Default`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ByteRepr<const N: usize>(pub [u8; N]);

impl<const N: usize> Default for ByteRepr<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> AsRef<[u8]> for ByteRepr<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsMut<[u8]> for ByteRepr<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> From<[u8; N]> for ByteRepr<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> From<ByteRepr<N>> for [u8; N] {
    fn from(repr: ByteRepr<N>) -> Self {
        repr.0
    }
}
