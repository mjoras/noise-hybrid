use core::fmt;

/// The tokens of a handshake pattern.
///
/// `e` and `s` send the sender's ephemeral and static public keys. `ekem`
/// and `skem` send an encapsulation to the peer's ephemeral and static keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    E,
    S,
    Ekem,
    Skem,
}

impl Token {
    const ALL: [Token; 4] = [Token::E, Token::S, Token::Ekem, Token::Skem];

    pub fn parse(symbol: &str) -> Option<Token> {
        Token::ALL
            .into_iter()
            .find(|token| token.symbol() == symbol)
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Token::E => "e",
            Token::S => "s",
            Token::Ekem => "ekem",
            Token::Skem => "skem",
        }
    }

    /// The token that sends the key this token encapsulates to. `None` for a
    /// token that is not an encapsulation.
    pub fn recipient_key(self) -> Option<Token> {
        match self {
            Token::E | Token::S => None,
            Token::Ekem => Some(Token::E),
            Token::Skem => Some(Token::S),
        }
    }
}

impl fmt::Display for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.symbol())
    }
}
