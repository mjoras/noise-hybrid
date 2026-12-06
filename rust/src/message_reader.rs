use crate::Error;

/// Reads the fields of a handshake message in order.
pub(crate) struct MessageReader<'a> {
    remaining: &'a [u8],
}

impl<'a> MessageReader<'a> {
    pub(crate) fn new(message: &'a [u8]) -> Self {
        Self { remaining: message }
    }

    pub(crate) fn read(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (field, remaining) = self
            .remaining
            .split_at_checked(length)
            .ok_or(Error::InvalidMessage("message too short"))?;

        self.remaining = remaining;

        Ok(field)
    }

    pub(crate) fn read_remaining(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.remaining)
    }
}
