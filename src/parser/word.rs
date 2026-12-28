//! Shell words, decoded the way the shell reads them
//!
//! The name of a program can be written many ways: `r\uby`, `$'py\x74hon3'`, `"ru"by`. A [`Word`]
//! holds the text after quote removal, and says when that text cannot be known because it comes
//! from an expansion (`"$X"`), a glob (`rub?`) or a brace list (`{ruby,-}`). Nothing is expanded
//! or run here.

/// Stands for the value of an expansion inside a decoded word. A shell word cannot hold a NUL,
/// so no literal text is mistaken for one.
const EXPANSION: char = '\0';

/// Characters that end a word when they are not quoted.
const OPERATORS: &[char] = &[';', '&', '|', '<', '>', '(', ')'];

/// Words that can come before a command's program name.
const KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "{",
];

/// One decoded shell word.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Word {
    /// The text after quote removal, with [`EXPANSION`] in place of each expansion.
    pub(crate) text: String,
    /// Has an unquoted expansion, glob or brace list, so it may become other words entirely.
    unstable: bool,
}

impl Word {
    /// Decode `source`, the source text of exactly one word.
    pub(crate) fn parse(source: &str) -> Word {
        let mut lexer = Lexer::new(source);
        let mut word = lexer.word();
        // `<(cmd)` or an operator the grammar read as part of the word: not plain text
        word.unstable |= lexer.peek().is_some();
        word
    }

    /// A word whose value cannot be known.
    pub(crate) fn unknown() -> Word {
        Word {
            text: EXPANSION.to_string(),
            unstable: true,
        }
    }

    /// True when this word may name a program that the text does not show. An option with a
    /// glob or brace character (`-I{}`) is still an option.
    pub(crate) fn hides_program(&self) -> bool {
        self.program_name().is_none()
            && (self.text.contains(EXPANSION) || (self.unstable && !self.text.starts_with('-')))
    }

    /// The lower-cased file name of the program this word names. None when it cannot be known;
    /// `"$DIR/jq"` is known, because whatever `DIR` holds the file is called `jq`.
    pub(crate) fn program_name(&self) -> Option<String> {
        if self.unstable {
            return None;
        }
        // zsh replaces `=ruby` with the path of ruby
        let path = self.text.trim_start_matches('=');
        let name = path.rsplit('/').next().unwrap_or(path);
        let known = !name.is_empty() && !name.starts_with('-') && !name.contains(EXPANSION);
        known.then(|| name.to_lowercase())
    }

    /// The text as shell source again, for reading a word that is itself a script.
    pub(crate) fn as_script(&self) -> String {
        self.text.replace(EXPANSION, "${x}")
    }
}

/// The words `env -S text` makes of `text`. None when it has an escape, whose rules differ from
/// the shell's, or an open quote.
pub(crate) fn split_for_env(text: &str) -> Option<Vec<Word>> {
    if text.contains('\\') {
        return None;
    }
    let words = shlex::split(text)?.into_iter().map(|t| Word {
        // `env -S` expands `${NAME}` itself and never splits the value
        text: t.replace('$', &EXPANSION.to_string()),
        unstable: false,
    });
    Some(words.collect())
}

/// One simple command of a script that was split without a syntax tree.
#[derive(Debug, Default)]
pub(crate) struct TextCommand {
    pub(crate) words: Vec<Word>,
    /// Reads the output of the command before it.
    pub(crate) piped: bool,
}

/// Split `script` into simple commands. For text the grammar cannot parse, so it is coarse: a
/// heredoc body is read as commands too.
pub(crate) fn split_commands(script: &str) -> Vec<TextCommand> {
    let mut lexer = Lexer::new(script);
    let mut commands = Vec::new();
    let mut cur = TextCommand::default();
    while let Some(c) = lexer.peek() {
        match c {
            ' ' | '\t' => lexer.pos += 1,
            '#' => {
                while lexer.peek().is_some_and(|c| c != '\n') {
                    lexer.pos += 1;
                }
            }
            '<' | '>' => lexer.redirect(),
            '&' if lexer.peek_at(1) == Some('>') => lexer.redirect(),
            '\n' | '(' if cur.words.is_empty() => lexer.pos += 1,
            '\n' | ';' | '&' | '|' | '(' | ')' => {
                lexer.pos += 1;
                let next = lexer.peek();
                // `a | b` and `a |& b`, not `a || b`
                let piped = c == '|' && next != Some('|');
                if (c == '|' && next == Some('&')) || next == Some(c) {
                    lexer.pos += 1;
                }
                let done = std::mem::replace(
                    &mut cur,
                    TextCommand {
                        words: Vec::new(),
                        piped,
                    },
                );
                commands.push(done);
            }
            _ => {
                let start = lexer.pos;
                let word = lexer.word();
                let source: String = lexer.chars[start..lexer.pos].iter().collect();
                // the `2` of `2>file`, and what comes before a program name, are not words of
                // the command
                let descriptor = matches!(lexer.peek(), Some('<' | '>'))
                    && source.chars().all(|c| c.is_ascii_digit());
                let prefix = cur.words.is_empty()
                    && (KEYWORDS.contains(&source.as_str()) || is_assignment(&source));
                if !descriptor && !prefix {
                    cur.words.push(word);
                }
            }
        }
    }
    commands.push(cur);
    commands.retain(|c| !c.words.is_empty());
    commands
}

/// `NAME=value` or `NAME+=value`, as written in front of a command.
pub(crate) fn is_assignment(source: &str) -> bool {
    source.split_once('=').is_some_and(|(name, _)| {
        let name = name.strip_suffix('+').unwrap_or(name);
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
}

impl Lexer {
    fn new(source: &str) -> Lexer {
        Lexer {
            chars: source.chars().collect(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.peek_at(0)
    }

    fn peek_at(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.pos + ahead).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    /// Skip a redirect operator and its target.
    fn redirect(&mut self) {
        let mut last = None;
        while let Some(c @ ('<' | '>' | '&' | '|')) = self.peek() {
            self.pos += 1;
            last = Some(c);
        }
        if self.peek() == Some('-') {
            self.pos += 1;
            // `2>&-` closes the descriptor and has no target; `<<-` has one
            if last == Some('&') {
                return;
            }
        }
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
        self.word();
    }

    /// Read one word, up to an unquoted blank, newline or operator.
    fn word(&mut self) -> Word {
        let mut word = Word::default();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(c, ' ' | '\t' | '\n') || OPERATORS.contains(&c) {
                break;
            }
            self.pos += 1;
            match c {
                '\\' => match self.bump() {
                    Some('\n') | None => {}
                    Some(c) => word.text.push(c),
                },
                '\'' => {
                    while let Some(c) = self.bump().filter(|&c| c != '\'') {
                        word.text.push(c);
                    }
                }
                '"' => self.double_quoted(&mut word.text),
                '$' if self.peek() == Some('\'') => {
                    self.pos += 1;
                    self.ansi_c_quoted(&mut word.text);
                }
                // $"…" is a double-quoted string that may be translated
                '$' if self.peek() == Some('"') => {
                    self.pos += 1;
                    self.double_quoted(&mut word.text);
                }
                '$' | '`' => word.unstable |= self.expansion(c, &mut word.text),
                '*' | '?' | '[' | '{' => {
                    word.text.push(c);
                    word.unstable = true;
                }
                _ => word.text.push(c),
            }
        }
        // `[` and `[[` alone are the test commands
        if matches!(self.chars[start..self.pos], ['['] | ['[', '[']) {
            word.unstable = false;
        }
        word
    }

    /// The rest of a `"…"` whose opening quote was read.
    fn double_quoted(&mut self, out: &mut String) {
        while let Some(c) = self.bump() {
            match c {
                '"' => return,
                '\\' => match self.peek() {
                    Some('\n') => self.pos += 1,
                    Some(c @ ('$' | '`' | '"' | '\\')) => {
                        self.pos += 1;
                        out.push(c);
                    }
                    _ => out.push('\\'),
                },
                '$' | '`' => {
                    self.expansion(c, out);
                }
                _ => out.push(c),
            }
        }
    }

    /// The rest of an expansion that starts with `first` (`$` or a backtick), which was read.
    /// False when the `$` is only a dollar sign.
    fn expansion(&mut self, first: char, out: &mut String) -> bool {
        match (first, self.peek()) {
            ('`', _) => self.skip_nested('`'),
            (_, Some(open @ ('{' | '(' | '['))) => {
                self.pos += 1;
                self.skip_nested(closer(open));
            }
            (_, Some(c)) if c.is_ascii_alphabetic() || c == '_' => {
                while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_') {
                    self.pos += 1;
                }
            }
            (_, Some('0'..='9' | '@' | '*' | '#' | '?' | '-' | '$' | '!')) => self.pos += 1,
            _ => {
                out.push('$');
                return false;
            }
        }
        out.push(EXPANSION);
        true
    }

    /// Skip to `close`, past the quotes and expansions inside. Keeps its own stack: nesting is
    /// up to the author of the command, and a stack overflow would leave it unchecked.
    fn skip_nested(&mut self, close: char) {
        let mut stack = vec![close];
        while let Some(&end) = stack.last() {
            let Some(c) = self.bump() else {
                return;
            };
            match c {
                '\\' => {
                    self.bump();
                }
                _ if c == end => {
                    stack.pop();
                }
                '\'' if end != '"' => while self.bump().is_some_and(|c| c != '\'') {},
                '"' | '`' => stack.push(c),
                '$' if matches!(self.peek(), Some('{' | '(')) => {
                    stack.extend(self.bump().map(closer));
                }
                '(' if end == ')' => stack.push(')'),
                _ => {}
            }
        }
    }

    /// The rest of a `$'…'` whose opening quote was read. The value ends at a NUL.
    fn ansi_c_quoted(&mut self, out: &mut String) {
        let start = out.len();
        while let Some(c) = self.bump() {
            match c {
                '\'' => break,
                '\\' => self.ansi_c_escape(out),
                _ => out.push(c),
            }
        }
        if let Some(nul) = out[start..].find('\0') {
            out.truncate(start + nul);
        }
    }

    fn ansi_c_escape(&mut self, out: &mut String) {
        let Some(c) = self.bump() else {
            return out.push('\\');
        };
        let value = match c {
            'a' => Some(0x07),
            'b' => Some(0x08),
            'e' | 'E' => Some(0x1b),
            'f' => Some(0x0c),
            'n' => Some(0x0a),
            'r' => Some(0x0d),
            't' => Some(0x09),
            'v' => Some(0x0b),
            '\\' | '\'' | '"' | '?' => Some(c as u32),
            'c' => self.bump().map(|c| c as u32 & 0x1f),
            '0'..='7' => {
                self.pos -= 1;
                self.digits(8, 3).map(|v| v & 0xff)
            }
            'x' if self.peek() == Some('{') => {
                self.pos += 1;
                let value = self.digits(16, usize::MAX).map(|v| v & 0xff);
                if self.peek() == Some('}') {
                    self.pos += 1;
                }
                value
            }
            'x' => self.digits(16, 2),
            'u' => self.digits(16, 4),
            'U' => self.digits(16, 8),
            _ => None,
        };
        match value {
            Some(v) => out.push(char::from_u32(v).unwrap_or(char::REPLACEMENT_CHARACTER)),
            // not an escape: the shell keeps the backslash
            None => out.extend(['\\', c]),
        }
    }

    /// Up to `max` digits in `radix`; None when there is not even one.
    fn digits(&mut self, radix: u32, max: usize) -> Option<u32> {
        let mut value = None;
        for _ in 0..max {
            let Some(d) = self.peek().and_then(|c| c.to_digit(radix)) else {
                break;
            };
            self.pos += 1;
            value = Some(value.unwrap_or(0u32).wrapping_mul(radix).wrapping_add(d));
        }
        value
    }
}

fn closer(open: char) -> char {
    match open {
        '{' => '}',
        '[' => ']',
        _ => ')',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_is_removed_the_way_the_shell_does_it() {
        for (source, text) in [
            ("python3", "python3"),
            (r"pyth\on3", "python3"),
            ("pyth\\\non3", "python3"),
            ("'py'\"th\"on3", "python3"),
            ("\"pyth\\\non3\"", "python3"),
            (r#""a\$b\c""#, r"a$b\c"),
            (r"'a\b'", r"a\b"),
            (r"$'py\x74hon3'", "python3"),
            (r"$'py\x{74}hon3'", "python3"),
            (r"$'\160ython3'", "python3"),
            (r"$'\u0070ython3'", "python3"),
            (r"$'\U00000070ython3'", "python3"),
            (r"p$'\x79'thon3", "python3"),
            (r"$'python3\0junk'", "python3"),
            (r"$'python3\x00junk'", "python3"),
            (r"$'a\'b\q\xz'", r"a'b\q\xz"),
            (r"$'\cA\e'", "\u{1}\u{1b}"),
            ("$\"python3\"", "python3"),
            ("a$", "a$"),
            ("100%", "100%"),
        ] {
            let word = Word::parse(source);
            assert_eq!(word.text, text, "{source}");
            assert!(!word.hides_program(), "{source}");
        }
    }

    #[test]
    fn program_name_is_known_only_when_the_text_shows_it() {
        for (source, name) in [
            ("/opt/homebrew/bin/python3", Some("python3")),
            ("~/bin/Ruby", Some("ruby")),
            ("=ruby", Some("ruby")),
            ("\"$HOME/bin/jq\"", Some("jq")),
            ("\"$(dirname \"$0\")/run.sh\"", Some("run.sh")),
            ("[", Some("[")),
            ("\"$X\"", None),
            ("\"${X:-ruby}\"", None),
            ("\"$(which ruby)\"", None),
            ("\"`which ruby`\"", None),
            ("\"/usr/bin/$X\"", None),
            ("ru\"$X\"by", None),
            // unquoted, so `X='python3 -'` makes two words of it
            ("$X/jq", None),
            ("/usr/bin/rub?", None),
            ("/usr/bin/rub*", None),
            ("rub[y]", None),
            ("{ruby,-}", None),
            ("<(x)", None),
            ("--", None),
            ("''", None),
        ] {
            assert_eq!(
                Word::parse(source).program_name().as_deref(),
                name,
                "{source}"
            );
        }
    }

    #[test]
    fn an_expansion_ends_where_the_shell_ends_it() {
        for source in [
            "\"${X:-\"a b\"}\"z",
            "\"$(echo ')' \"$(echo ')')\" ')')\"z",
            "\"$(echo \\))\"z",
            "\"`echo \"a\"`\"z",
            "\"$((1 + (2)))\"z",
            "\"$1\"z",
            "\"$X\"z",
        ] {
            assert_eq!(Word::parse(source).text, "\0z", "{source}");
        }
    }

    #[test]
    fn deep_nesting_and_open_quotes_do_not_crash() {
        for source in [
            "\"$(".repeat(50_000),
            "${".repeat(50_000),
            "`\"".repeat(50_000),
            "'open".to_string(),
            "\"open\\".to_string(),
            "$'open\\".to_string(),
            "$'\\x".to_string(),
            "$'\\u{fffff}\\U99999999'".to_string(),
            "日本\\".to_string(),
        ] {
            Word::parse(&source);
            split_commands(&source);
        }
    }

    #[test]
    fn text_is_split_into_piped_commands() {
        let split = |s: &str| -> Vec<(String, bool)> {
            split_commands(s)
                .into_iter()
                .map(|c| {
                    let words: Vec<_> = c.words.into_iter().map(|w| w.text).collect();
                    (words.join(" "), c.piped)
                })
                .collect()
        };
        let cmd = |s: &str, piped| (s.to_string(), piped);
        assert_eq!(
            split("if A=1 a 'x | y' 2>&1 |& b >f; then c || d && e | # note\n g; fi"),
            [
                cmd("a x | y", false),
                cmd("b", true),
                cmd("c", false),
                cmd("d", false),
                cmd("e", false),
                cmd("g", true),
                cmd("fi", false),
            ]
        );
        assert_eq!(
            split("a &>f x | (b) & c <<<x | 2>&- d <<-E e"),
            [
                cmd("a x", false),
                cmd("b", true),
                cmd("c", false),
                cmd("d e", true)
            ]
        );
    }
}
