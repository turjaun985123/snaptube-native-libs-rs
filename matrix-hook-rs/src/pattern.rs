//! The tiny regex-subset engine the port needs.
//!
//! Both native libraries match SO pathnames and creator-SO names against
//! POSIX extended regexes with `regcomp`/`regexec` (imports in both
//! libraries; the pthread library logs `Bad pattern: %s, compile error
//! code: %d` when a pattern fails to compile). Every pattern actually
//! shipped in the two binaries uses only four constructs:
//!
//! * `.*`   — any run of characters
//! * `\.`, `\+`, `\\` — escaped literals
//! * `$`    — end anchor (only at the end of the pattern)
//! * plain literal characters (including a bare `.` = any single char)
//!
//! This module implements exactly that subset — enough to evaluate every
//! pattern evidenced in the binaries — and rejects anything outside it
//! as [`crate::HookError::BadPattern`], mirroring the native
//! compile-failure path. It is a modelling convenience, **not** a general
//! regex engine.

use crate::HookError;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// `.*`
    AnyRun,
    /// `.` (unescaped)
    AnyChar,
    /// A single literal character (plain or escaped).
    Literal(char),
    /// `$` at the very end of the pattern.
    EndAnchor,
}

/// Compile `pattern` into tokens, or report it as a bad pattern.
///
/// Mirrors the failure cases evidenced in the binaries: an empty pattern
/// (`pathname is null` / `pathname is empty` in the semi-dlfcn strings),
/// a dangling escape, and a bare `*` with nothing to repeat.
pub fn compile(pattern: &str) -> Result<Vec<Token>, HookError> {
    if pattern.is_empty() {
        return Err(HookError::BadPattern(pattern.to_string()));
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if i + 1 >= chars.len() {
                    return Err(HookError::BadPattern(pattern.to_string()));
                }
                tokens.push(Token::Literal(chars[i + 1]));
                i += 2;
            }
            '.' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    tokens.push(Token::AnyRun);
                    i += 2;
                } else {
                    tokens.push(Token::AnyChar);
                    i += 1;
                }
            }
            '*' => {
                // A `*` that does not follow `.` is outside the evidenced
                // subset (and a compile error in a real regex too when it
                // has nothing to repeat).
                return Err(HookError::BadPattern(pattern.to_string()));
            }
            '$' if i + 1 == chars.len() => {
                tokens.push(Token::EndAnchor);
                i += 1;
            }
            c => {
                tokens.push(Token::Literal(c));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

/// Validate a pattern without matching anything (the `regcomp` step).
pub fn validate(pattern: &str) -> Result<(), HookError> {
    compile(pattern).map(|_| ())
}

/// Does `text` match `pattern` under the subset semantics?
///
/// Matching is unanchored at the start (like `regexec`): the pattern may
/// begin matching at any offset, unless it consumes the whole string via
/// leading `.*` as all the shipped patterns do.
pub fn is_match(pattern: &str, text: &str) -> Result<bool, HookError> {
    let tokens = compile(pattern)?;
    let text_chars: Vec<char> = text.chars().collect();
    // Try every start offset (regexec-style unanchored search).
    for start in 0..=text_chars.len() {
        if match_here(&tokens, 0, &text_chars, start) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn match_here(tokens: &[Token], ti: usize, text: &[char], si: usize) -> bool {
    if ti == tokens.len() {
        return true;
    }
    match &tokens[ti] {
        Token::EndAnchor => si == text.len(),
        Token::AnyChar => si < text.len() && match_here(tokens, ti + 1, text, si + 1),
        Token::Literal(c) => {
            si < text.len() && text[si] == *c && match_here(tokens, ti + 1, text, si + 1)
        }
        Token::AnyRun => {
            // Greedy-with-backtracking over every possible run length.
            let mut end = si;
            loop {
                if match_here(tokens, ti + 1, text, end) {
                    return true;
                }
                if end >= text.len() {
                    return false;
                }
                end += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_patterns_compile() {
        for p in [
            ".*/.*\\.so$",
            ".*libwechatbacktrace\\.so$",
            ".*libc\\+\\+\\.so$",
            ".*/libmatrix-pthreadhook\\.so$",
            ".*\\.so$",
        ] {
            assert!(validate(p).is_ok(), "pattern {p}");
        }
    }

    #[test]
    fn bad_patterns_rejected() {
        assert!(validate("").is_err());
        assert!(validate("abc\\").is_err());
        assert!(validate("*abc").is_err());
    }

    #[test]
    fn matching_works() {
        assert!(is_match(".*/.*\\.so$", "/data/app/lib/libfoo.so").unwrap());
        assert!(!is_match(".*/.*\\.so$", "/data/app/lib/libfoo.txt").unwrap());
        assert!(is_match(".*libwechatbacktrace\\.so$", "/x/libwechatbacktrace.so").unwrap());
        assert!(!is_match(".*libwechatbacktrace\\.so$", "/x/libother.so").unwrap());
        assert!(is_match(".*libc\\+\\+\\.so$", "/x/libc++.so").unwrap());
        assert!(!is_match(".*libc\\+\\+\\.so$", "/x/libc.so").unwrap());
    }
}
