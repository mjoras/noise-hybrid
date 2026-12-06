use alloc::vec::Vec;
use core::fmt;

use super::{MessagePattern, Role, Token};

const PRE_MESSAGE_SEPARATOR: &str = "...";

/// The handshake patterns of the `mlkem` modifier, each written in its
/// tokens.
///
/// `KKnoss` and `IKnoss` are the `KK` and `IK` of the Noise specification
/// without their `ss` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandshakePattern {
    N,
    NN,
    NK,
    NX1,
    X1N,
    X1K,
    X1X1,
    KN,
    KKnoss,
    KX1,
    IN,
    IKnoss,
    IX1,
}

impl HandshakePattern {
    pub const ALL: [HandshakePattern; 13] = [
        HandshakePattern::N,
        HandshakePattern::NN,
        HandshakePattern::NK,
        HandshakePattern::NX1,
        HandshakePattern::X1N,
        HandshakePattern::X1K,
        HandshakePattern::X1X1,
        HandshakePattern::KN,
        HandshakePattern::KKnoss,
        HandshakePattern::KX1,
        HandshakePattern::IN,
        HandshakePattern::IKnoss,
        HandshakePattern::IX1,
    ];

    pub fn from_name(name: &str) -> Option<HandshakePattern> {
        HandshakePattern::ALL
            .into_iter()
            .find(|pattern| pattern.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            HandshakePattern::N => "N",
            HandshakePattern::NN => "NN",
            HandshakePattern::NK => "NK",
            HandshakePattern::NX1 => "NX1",
            HandshakePattern::X1N => "X1N",
            HandshakePattern::X1K => "X1K",
            HandshakePattern::X1X1 => "X1X1",
            HandshakePattern::KN => "KN",
            HandshakePattern::KKnoss => "KKnoss",
            HandshakePattern::KX1 => "KX1",
            HandshakePattern::IN => "IN",
            HandshakePattern::IKnoss => "IKnoss",
            HandshakePattern::IX1 => "IX1",
        }
    }

    /// The static keys the parties know before the handshake begins.
    pub fn pre_messages(self) -> Vec<MessagePattern> {
        let lines = self.lines();
        let separator = Self::separator_index(lines).unwrap_or(0);

        Self::parse(&lines[..separator])
    }

    pub fn messages(self) -> Vec<MessagePattern> {
        let lines = self.lines();
        let first = Self::separator_index(lines).map_or(0, |separator| separator + 1);

        Self::parse(&lines[first..])
    }

    /// Whether the owner has a static key in this pattern.
    pub fn has_static(self, owner: Role) -> bool {
        self.pre_messages()
            .iter()
            .chain(self.messages().iter())
            .any(|message| message.sender() == owner && message.contains(Token::S))
    }

    /// Whether the owner's static key is known to its peer before the
    /// handshake.
    pub fn is_static_known_in_advance(self, owner: Role) -> bool {
        self.pre_messages()
            .iter()
            .any(|message| message.sender() == owner)
    }

    fn lines(self) -> &'static [&'static str] {
        match self {
            HandshakePattern::N => &["<- s", "...", "-> skem"],
            HandshakePattern::NN => &["-> e", "<- ekem"],
            HandshakePattern::NK => &["<- s", "...", "-> e, skem", "<- ekem"],
            HandshakePattern::NX1 => &["-> e", "<- ekem, s", "-> skem"],
            HandshakePattern::X1N => &["-> e", "<- ekem", "-> s", "<- skem"],
            HandshakePattern::X1K => &["<- s", "...", "-> e, skem", "<- ekem", "-> s", "<- skem"],
            HandshakePattern::X1X1 => &["-> e", "<- ekem, s", "-> skem, s", "<- skem"],
            HandshakePattern::KN => &["-> s", "...", "-> e", "<- ekem, skem"],
            HandshakePattern::KKnoss => &["-> s", "<- s", "...", "-> e, skem", "<- ekem, skem"],
            HandshakePattern::KX1 => &["-> s", "...", "-> e", "<- ekem, skem, s", "-> skem"],
            HandshakePattern::IN => &["-> e, s", "<- ekem, skem"],
            HandshakePattern::IKnoss => &["<- s", "...", "-> e, skem, s", "<- ekem, skem"],
            HandshakePattern::IX1 => &["-> e, s", "<- ekem, skem, s", "-> skem"],
        }
    }

    fn separator_index(lines: &[&str]) -> Option<usize> {
        lines.iter().position(|line| *line == PRE_MESSAGE_SEPARATOR)
    }

    fn parse(lines: &[&str]) -> Vec<MessagePattern> {
        lines
            .iter()
            .map(|line| MessagePattern::parse(line).expect("built-in patterns are well formed"))
            .collect()
    }
}

impl fmt::Display for HandshakePattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sends(pattern: HandshakePattern, sender: Role, token: Token) -> bool {
        pattern
            .messages()
            .iter()
            .any(|message| message.sender() == sender && message.contains(token))
    }

    #[test]
    fn responder_never_has_an_ephemeral_key() {
        for pattern in HandshakePattern::ALL {
            assert!(!sends(pattern, Role::Responder, Token::E), "{pattern}");
            assert!(!sends(pattern, Role::Initiator, Token::Ekem), "{pattern}");
        }
    }

    #[test]
    fn initiator_has_an_ephemeral_key_exactly_when_responder_encapsulates_to_it() {
        for pattern in HandshakePattern::ALL {
            assert_eq!(
                sends(pattern, Role::Initiator, Token::E),
                sends(pattern, Role::Responder, Token::Ekem),
                "{pattern}"
            );
        }

        assert!(!sends(HandshakePattern::N, Role::Initiator, Token::E));
        assert!(sends(HandshakePattern::NK, Role::Initiator, Token::E));
    }

    #[test]
    fn describes_static_keys() {
        assert!(!HandshakePattern::NX1.has_static(Role::Initiator));
        assert!(HandshakePattern::NX1.has_static(Role::Responder));
        assert!(!HandshakePattern::NX1.is_static_known_in_advance(Role::Responder));

        assert!(HandshakePattern::NK.has_static(Role::Responder));
        assert!(HandshakePattern::NK.is_static_known_in_advance(Role::Responder));

        assert!(HandshakePattern::KN.is_static_known_in_advance(Role::Initiator));
        assert!(!HandshakePattern::KN.has_static(Role::Responder));

        assert!(HandshakePattern::KKnoss.is_static_known_in_advance(Role::Initiator));
        assert!(HandshakePattern::KKnoss.is_static_known_in_advance(Role::Responder));
    }
}
