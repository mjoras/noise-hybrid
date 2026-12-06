use alloc::vec::Vec;

use super::{Role, Token};

const INITIATOR_ARROW: &str = "->";
const RESPONDER_ARROW: &str = "<-";

/// One line of a handshake pattern: a sender and the tokens it sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePattern {
    sender: Role,
    tokens: Vec<Token>,
}

impl MessagePattern {
    pub fn new(sender: Role, tokens: Vec<Token>) -> Self {
        Self { sender, tokens }
    }

    /// Parses a line in the notation of the Noise specification, such as
    /// `"-> e, skem"`. `None` if the line has an unknown direction or token.
    pub fn parse(line: &str) -> Option<MessagePattern> {
        let (arrow, tokens) = line.split_at_checked(2)?;

        Some(MessagePattern::new(
            Self::parse_sender(arrow)?,
            Self::parse_tokens(tokens)?,
        ))
    }

    pub fn sender(&self) -> Role {
        self.sender
    }

    pub fn tokens(&self) -> &[Token] {
        &self.tokens
    }

    pub fn contains(&self, token: Token) -> bool {
        self.tokens.contains(&token)
    }

    fn parse_sender(arrow: &str) -> Option<Role> {
        match arrow {
            INITIATOR_ARROW => Some(Role::Initiator),
            RESPONDER_ARROW => Some(Role::Responder),
            _ => None,
        }
    }

    fn parse_tokens(tokens: &str) -> Option<Vec<Token>> {
        tokens.split(',').map(str::trim).map(Token::parse).collect()
    }
}
