/// A source of random bytes.
///
/// The library never reaches for randomness on its own: whoever generates a
/// key or runs a handshake says where it comes from. That keeps the library
/// usable where there is no operating system to ask, and lets a handshake
/// be reproduced exactly in a test.
pub trait RandomSource {
    fn fill(&mut self, bytes: &mut [u8]);
}

/// The operating system's cryptographic random number generator.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRandom;

#[cfg(feature = "std")]
impl RandomSource for SystemRandom {
    fn fill(&mut self, bytes: &mut [u8]) {
        getrandom::fill(bytes).expect("the operating system provides randomness");
    }
}
