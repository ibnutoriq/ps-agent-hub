#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsnCommand {
    Allow {
        target: Option<u32>,
        force_high: bool,
    },
    AllowSession {
        target: Option<u32>,
    },
    Deny {
        target: Option<u32>,
    },
    Option {
        target: Option<u32>,
        choice: u32,
    },
    Detail {
        target: Option<u32>,
    },
    HandoffPhone {
        target: Option<u32>,
    },
    Status,
}

/// Parses a short DualSense reply from PSN Game Base into a structured command.
///
/// Supported formats (case-insensitive, surrounding whitespace ignored):
/// - Single-token commands (target oldest pending):
///   `y`, `ya`, `ok`, `y!`, `a`, `n`, `no`, `1`..`9`, `d`, `i`, `s`
/// - Prefixed commands (target specific `#short_id`):
///   `2 y`, `2 y!`, `1 n`, `#2 y`, `#2 y!`, `#3 2`, `2 a`, `2 d`, `2 i`
/// - Compact suffixed commands (matching prompt hints):
///   `y2`, `y2!`, `y!2`, `a2`, `n2`, `d2`, `i2`
/// - Any unrecognized text / casual chat returns `None`.
pub fn parse_psn_reply(raw: &str) -> Option<PsnCommand> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    match tokens.as_slice() {
        [single] => parse_single_token(single),
        [prefix, action] => {
            let target = parse_target_prefix(prefix)?;
            parse_action_for_target(action, Some(target))
        }
        _ => None,
    }
}

fn parse_single_token(token: &str) -> Option<PsnCommand> {
    let lower = token.to_ascii_lowercase();
    if lower == "s" {
        return Some(PsnCommand::Status);
    }

    if let Some(cmd) = parse_action_for_target(&lower, None) {
        return Some(cmd);
    }

    parse_compact_suffixed(&lower)
}

fn parse_target_prefix(token: &str) -> Option<u32> {
    let digits = token.strip_prefix('#').unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = digits.parse::<u32>().ok()?;
    (id >= 1).then_some(id)
}

fn parse_action_for_target(token: &str, target: Option<u32>) -> Option<PsnCommand> {
    let lower = token.to_ascii_lowercase();
    match lower.as_str() {
        "y" | "ya" | "ok" => Some(PsnCommand::Allow {
            target,
            force_high: false,
        }),
        "y!" | "ya!" => Some(PsnCommand::Allow {
            target,
            force_high: true,
        }),
        "a" => Some(PsnCommand::AllowSession { target }),
        "n" | "no" => Some(PsnCommand::Deny { target }),
        "1" => Some(PsnCommand::Option { target, choice: 1 }),
        "2" => Some(PsnCommand::Option { target, choice: 2 }),
        "3" => Some(PsnCommand::Option { target, choice: 3 }),
        "4" => Some(PsnCommand::Option { target, choice: 4 }),
        "5" => Some(PsnCommand::Option { target, choice: 5 }),
        "6" => Some(PsnCommand::Option { target, choice: 6 }),
        "7" => Some(PsnCommand::Option { target, choice: 7 }),
        "8" => Some(PsnCommand::Option { target, choice: 8 }),
        "9" => Some(PsnCommand::Option { target, choice: 9 }),
        "d" => Some(PsnCommand::Detail { target }),
        "i" => Some(PsnCommand::HandoffPhone { target }),
        _ => None,
    }
}

fn parse_compact_suffixed(lower: &str) -> Option<PsnCommand> {
    if let Some(rest) = lower.strip_prefix("y!") {
        let target = parse_positive_digits(rest)?;
        return Some(PsnCommand::Allow {
            target: Some(target),
            force_high: true,
        });
    }

    if let Some(rest) = lower.strip_prefix('y') {
        if let Some(digits) = rest.strip_suffix('!') {
            let target = parse_positive_digits(digits)?;
            return Some(PsnCommand::Allow {
                target: Some(target),
                force_high: true,
            });
        }
        let target = parse_positive_digits(rest)?;
        return Some(PsnCommand::Allow {
            target: Some(target),
            force_high: false,
        });
    }

    if let Some(rest) = lower.strip_prefix('a') {
        let target = parse_positive_digits(rest)?;
        return Some(PsnCommand::AllowSession {
            target: Some(target),
        });
    }

    if let Some(rest) = lower.strip_prefix('n') {
        let target = parse_positive_digits(rest)?;
        return Some(PsnCommand::Deny {
            target: Some(target),
        });
    }

    if let Some(rest) = lower.strip_prefix('d') {
        let target = parse_positive_digits(rest)?;
        return Some(PsnCommand::Detail {
            target: Some(target),
        });
    }

    if let Some(rest) = lower.strip_prefix('i') {
        let target = parse_positive_digits(rest)?;
        return Some(PsnCommand::HandoffPhone {
            target: Some(target),
        });
    }

    None
}

fn parse_positive_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = s.parse::<u32>().ok()?;
    (val >= 1).then_some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_psn_replies_single_and_prefixed() {
        assert_eq!(
            parse_psn_reply("y"),
            Some(PsnCommand::Allow {
                target: None,
                force_high: false
            })
        );
        assert_eq!(
            parse_psn_reply("YA"),
            Some(PsnCommand::Allow {
                target: None,
                force_high: false
            })
        );
        assert_eq!(
            parse_psn_reply("  ok  "),
            Some(PsnCommand::Allow {
                target: None,
                force_high: false
            })
        );
        assert_eq!(
            parse_psn_reply("y!"),
            Some(PsnCommand::Allow {
                target: None,
                force_high: true
            })
        );
        assert_eq!(
            parse_psn_reply("Y!"),
            Some(PsnCommand::Allow {
                target: None,
                force_high: true
            })
        );
        assert_eq!(
            parse_psn_reply("a"),
            Some(PsnCommand::AllowSession { target: None })
        );
        assert_eq!(
            parse_psn_reply("n"),
            Some(PsnCommand::Deny { target: None })
        );
        assert_eq!(
            parse_psn_reply("NO"),
            Some(PsnCommand::Deny { target: None })
        );
        for choice in 1..=9 {
            assert_eq!(
                parse_psn_reply(&choice.to_string()),
                Some(PsnCommand::Option {
                    target: None,
                    choice
                })
            );
            assert_eq!(
                parse_psn_reply(&format!("#3 {choice}")),
                Some(PsnCommand::Option {
                    target: Some(3),
                    choice
                })
            );
        }
        assert_eq!(
            parse_psn_reply("d"),
            Some(PsnCommand::Detail { target: None })
        );
        assert_eq!(
            parse_psn_reply("i"),
            Some(PsnCommand::HandoffPhone { target: None })
        );
        assert_eq!(parse_psn_reply("s"), Some(PsnCommand::Status));

        // Prefixed forms
        assert_eq!(
            parse_psn_reply("2 y"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: false
            })
        );
        assert_eq!(
            parse_psn_reply("2 y!"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: true
            })
        );
        assert_eq!(
            parse_psn_reply("1 n"),
            Some(PsnCommand::Deny { target: Some(1) })
        );
        assert_eq!(
            parse_psn_reply("#2 y"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: false
            })
        );
        assert_eq!(
            parse_psn_reply("#2 y!"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: true
            })
        );
        assert_eq!(
            parse_psn_reply("#3 2"),
            Some(PsnCommand::Option {
                target: Some(3),
                choice: 2
            })
        );

        // Compact suffixed forms matching sanitizer prompt hints
        assert_eq!(
            parse_psn_reply("y2"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: false
            })
        );
        assert_eq!(
            parse_psn_reply("y2!"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: true
            })
        );
        assert_eq!(
            parse_psn_reply("y!2"),
            Some(PsnCommand::Allow {
                target: Some(2),
                force_high: true
            })
        );
        assert_eq!(
            parse_psn_reply("a3"),
            Some(PsnCommand::AllowSession { target: Some(3) })
        );
        assert_eq!(
            parse_psn_reply("n4"),
            Some(PsnCommand::Deny { target: Some(4) })
        );
        assert_eq!(
            parse_psn_reply("d1"),
            Some(PsnCommand::Detail { target: Some(1) })
        );
        assert_eq!(
            parse_psn_reply("i2"),
            Some(PsnCommand::HandoffPhone { target: Some(2) })
        );

        // Random chat noise must be ignored
        for noise in [
            "",
            "   ",
            "gg nice game",
            "hello",
            "yes please",
            "ok bro",
            "0",
            "10",
            "123",
            "0 y",
            "#0 n",
            "y0",
            "2 s",
            "2 hello",
            "2 10",
            "y 2 extra",
        ] {
            assert_eq!(
                parse_psn_reply(noise),
                None,
                "expected None for chat noise {noise:?}"
            );
        }
    }
}
