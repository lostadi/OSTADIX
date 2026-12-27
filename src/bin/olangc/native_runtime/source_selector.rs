//! Case-sensitive source inventory matching, independent of the capture worker.
//! Python's fnmatchcase operates on Unicode characters, including '/', newline
//! and leading dots. Project globs have different segment and '**' semantics.

enum Token {
    Literal(char),
    Any,
    Star,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Token {
    fn accepts(&self, c: char) -> bool {
        match self {
            Self::Literal(literal) => *literal == c,
            Self::Any => true,
            Self::Star => false,
            Self::Class { negated, ranges } => {
                ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *negated
            }
        }
    }
}

// A leading '!' negates, and ']' immediately after the opening delimiter or
// negation is an ordinary member. The caller supplies just the class contents.
fn class(mut input: &[char]) -> Token {
    let mut negated = input.starts_with(&['!']);
    if negated {
        input = &input[1..];
    }
    let mut ranges = Vec::new();
    while let Some((&lo, rest)) = input.split_first() {
        // Select the endpoints before dropping descending ranges. A dropped
        // prefix can expose '!' as a negation marker. When the marker was
        // itself a range endpoint the hyphen and upper bound turn into two
        // literals, without shifting the subsequent range boundaries.
        let high = if let ['-', hi, tail @ ..] = rest {
            input = tail;
            Some(*hi)
        } else {
            input = rest;
            None
        };
        let hi = high.unwrap_or(lo);
        if lo > hi {
            continue;
        }
        if ranges.is_empty() && !negated && lo == '!' {
            negated = true;
            if high.is_some() {
                ranges.extend([('-', '-'), (hi, hi)]);
            }
        } else {
            ranges.push((lo, hi));
        }
    }
    Token::Class { negated, ranges }
}

pub(super) struct Selector(Vec<Token>);

impl Selector {
    pub(super) fn new(pattern: &str) -> Self {
        let chars: Vec<_> = pattern.chars().collect();
        let last_close = chars.iter().rposition(|c| *c == ']');
        let mut tokens = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            i += 1;
            let token = match c {
                '*' if matches!(tokens.last(), Some(Token::Star)) => continue,
                '*' => Token::Star,
                '?' => Token::Any,
                '[' => {
                    let mut j = i + usize::from(chars.get(i) == Some(&'!'));
                    j += usize::from(chars.get(j) == Some(&']'));
                    // An unclosed '[' is literal. Checking the last possible
                    // close keeps a long run of unmatched '[' linear.
                    if last_close.is_some_and(|end| j <= end) {
                        while chars[j] != ']' {
                            j += 1;
                        }
                        let token = class(&chars[i..j]);
                        i = j + 1;
                        token
                    } else {
                        Token::Literal(c)
                    }
                }
                literal => Token::Literal(literal),
            };
            tokens.push(token);
        }
        Self(tokens)
    }

    pub(super) fn matches(&self, source: &str) -> bool {
        // Try a star at zero width. After the next star, earlier stars need
        // no revisiting: any surplus input can be absorbed by the latest one.
        let mut chars = source.chars();
        let mut cursor = 0;
        let mut retry = None;
        loop {
            match self.0.get(cursor) {
                Some(Token::Star) => {
                    cursor += 1;
                    retry = Some((cursor, chars.clone()));
                }
                None if chars.as_str().is_empty() => return true,
                Some(token) if chars.next().is_some_and(|c| token.accepts(c)) => cursor += 1,
                _ => {
                    let Some((after_star, remaining)) = &mut retry else {
                        return false;
                    };
                    if remaining.next().is_none() {
                        return false;
                    }
                    cursor = *after_star;
                    chars = remaining.clone();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_selectors_match_complete_unicode_paths() {
        for (pattern, path, expected) in [
            ("generated/*.c", "generated/config.c", true),
            ("configure/*.c", "runtime.c", false),
            ("*.c", ".cache/nested/probe.c", true),
            ("*.c", "a.C", false),
            ("*", "", true),
            ("?", "", false),
            ("?", "🦀", true),
            ("a?b", "a\nb", true),
            ("*a*b*ab", "za/baaabab", true),
            ("[!a-c]", "b", false),
            ("[]-]x", "]x", true),
            ("[z-a]", "a", false),
            ("[!z-a]", "a", true),
            ("[?", "[x", true),
            ("*a", "*ba", true),
            ("*a", "a\n", false),
        ] {
            assert_eq!(
                Selector::new(pattern).matches(path),
                expected,
                "{pattern:?} vs {path:?}"
            );
        }
    }
}
