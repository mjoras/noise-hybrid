use super::{MessagePattern, Role, Token};

/// Checks that a pattern can be carried out.
///
/// An encapsulation needs its recipient's public key, so the party that
/// sends one must already have been sent that key. A party has one ephemeral
/// key and one static key, and sends each at most once.
pub(crate) struct PatternValidator;

impl PatternValidator {
    pub(crate) fn is_valid(pre_messages: &[MessagePattern], messages: &[MessagePattern]) -> bool {
        Self::are_pre_messages_valid(pre_messages)
            && Self::do_messages_alternate(messages)
            && Self::are_keys_sent_once(pre_messages, messages)
            && Self::are_recipient_keys_known(pre_messages, messages)
    }

    /// A pre-message can only contain a static key.
    fn are_pre_messages_valid(pre_messages: &[MessagePattern]) -> bool {
        pre_messages
            .iter()
            .all(|pre_message| pre_message.tokens() == [Token::S])
    }

    /// Messages must alternate, starting with the initiator.
    fn do_messages_alternate(messages: &[MessagePattern]) -> bool {
        messages
            .iter()
            .zip(Role::ALL.into_iter().cycle())
            .all(|(message, expected)| message.sender() == expected)
    }

    /// No party sends its ephemeral key twice, or its static key twice,
    /// counting a pre-message as sending.
    fn are_keys_sent_once(pre_messages: &[MessagePattern], messages: &[MessagePattern]) -> bool {
        Role::ALL.into_iter().all(|sender| {
            [Token::E, Token::S].into_iter().all(|key| {
                let sent = pre_messages
                    .iter()
                    .chain(messages)
                    .filter(|message| message.sender() == sender)
                    .flat_map(|message| message.tokens())
                    .filter(|token| **token == key)
                    .count();

                sent <= 1
            })
        })
    }

    /// Every encapsulation is to a key its sender's peer has sent before.
    fn are_recipient_keys_known(
        pre_messages: &[MessagePattern],
        messages: &[MessagePattern],
    ) -> bool {
        messages.iter().enumerate().all(|(index, message)| {
            let has_received = |key: Token| {
                pre_messages
                    .iter()
                    .chain(&messages[..index])
                    .any(|earlier| earlier.sender() != message.sender() && earlier.contains(key))
            };

            message
                .tokens()
                .iter()
                .filter_map(|token| token.recipient_key())
                .all(has_received)
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::pattern::HandshakePattern;

    fn parse(lines: &[&str]) -> Vec<MessagePattern> {
        lines
            .iter()
            .map(|line| MessagePattern::parse(line).expect("test patterns are well formed"))
            .collect()
    }

    fn is_valid(lines: &[&str]) -> bool {
        PatternValidator::is_valid(&[], &parse(lines))
    }

    fn is_valid_after(pre_messages: &[&str], lines: &[&str]) -> bool {
        PatternValidator::is_valid(&parse(pre_messages), &parse(lines))
    }

    #[test]
    fn accepts_every_defined_pattern() {
        for pattern in HandshakePattern::ALL {
            assert!(
                PatternValidator::is_valid(&pattern.pre_messages(), &pattern.messages()),
                "{pattern}"
            );
        }
    }

    #[test]
    fn accepts_encapsulations_to_keys_already_sent() {
        assert!(is_valid(&["-> e", "<- ekem, s", "-> skem"]));
        assert!(is_valid_after(&["<- s"], &["-> skem"]));
    }

    #[test]
    fn rejects_pre_messages_other_than_a_static_key() {
        assert!(!is_valid_after(&["-> e"], &["-> e", "<- ekem"]));
        assert!(!is_valid_after(&["<- s, s"], &["-> skem"]));
        assert!(!is_valid_after(&["<- skem"], &["-> e", "<- ekem"]));
    }

    #[test]
    fn rejects_messages_that_do_not_alternate() {
        assert!(!is_valid(&["<- e", "-> ekem"]));
        assert!(!is_valid(&["-> e", "-> s", "<- ekem"]));
    }

    #[test]
    fn rejects_encapsulation_to_an_ephemeral_key_not_yet_sent() {
        assert!(!is_valid(&["-> ekem"]));
        assert!(!is_valid(&["-> e, ekem"]));
        assert!(!is_valid(&["-> s", "<- ekem"]));
        assert!(!is_valid(&["-> e", "<- ekem", "-> ekem"]));
    }

    #[test]
    fn rejects_encapsulation_to_a_static_key_not_yet_known() {
        assert!(!is_valid(&["-> skem"]));
        assert!(!is_valid(&["-> e", "<- ekem, skem"]));
        assert!(!is_valid(&["-> e, skem", "<- ekem, s"]));
        assert!(!is_valid_after(&["-> s"], &["-> skem"]));
    }

    #[test]
    fn rejects_a_key_sent_twice() {
        assert!(!is_valid(&["-> e, e", "<- ekem"]));
        assert!(!is_valid(&["-> e", "<- ekem", "-> e"]));
        assert!(!is_valid(&["-> e, s", "<- ekem", "-> s"]));
        assert!(!is_valid_after(&["-> s"], &["-> e, s", "<- ekem, skem"]));
        assert!(!is_valid_after(&["<- s", "<- s"], &["-> skem"]));
    }
}
