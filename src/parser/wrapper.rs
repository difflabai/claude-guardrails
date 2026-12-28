//! Wrapper command detection and unwrapping
//!
//! Handles commands like sudo, timeout, env, etc. that wrap other commands.

use std::collections::{HashSet, VecDeque};

use crate::parser::word::{is_assignment, split_for_env, Word};

/// Default wrapper commands to detect
pub const DEFAULT_WRAPPERS: &[&str] = &[
    "sudo",
    "timeout",
    "xargs",
    "env",
    "nice",
    "nohup",
    "ionice",
    "strace",
    "time",
    "unbuffer",
    "watch",
    "caffeinate", // macOS
    "doas",       // BSD sudo alternative
];

/// Extract the actual command from wrapper commands
///
/// Example: "sudo timeout 30 rm -rf /" -> ["rm -rf /"]
/// Example: "env VAR=val command arg" -> ["command arg"]
pub fn unwrap_command(command: &str, wrappers: &[String]) -> Vec<String> {
    let wrapper_set: HashSet<&str> = wrappers.iter().map(|s| s.as_str()).collect();
    let mut results = Vec::new();

    // Tokenize the command
    let tokens = match shlex::split(command) {
        Some(t) => t,
        None => return vec![command.to_string()],
    };

    if tokens.is_empty() {
        return vec![command.to_string()];
    }

    // Recursively unwrap
    let unwrapped = unwrap_tokens(&tokens, &wrapper_set);

    if unwrapped.is_empty() {
        results.push(command.to_string());
    } else {
        for cmd_tokens in unwrapped {
            results.push(cmd_tokens.join(" "));
        }
    }

    results
}

/// Recursively unwrap tokens
fn unwrap_tokens(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    if tokens.is_empty() {
        return Vec::new();
    }

    let first = &tokens[0];

    // If not a wrapper, return as-is
    if !wrappers.contains(first.as_str()) {
        return vec![tokens.to_vec()];
    }

    // Handle specific wrappers
    match first.as_str() {
        "sudo" => unwrap_sudo(tokens, wrappers),
        "timeout" => unwrap_timeout(tokens, wrappers),
        "env" => unwrap_env(tokens, wrappers),
        "nice" | "ionice" | "nohup" | "strace" | "time" | "unbuffer" => {
            unwrap_simple_prefix(tokens, wrappers)
        }
        "xargs" => unwrap_xargs(tokens, wrappers),
        "watch" => unwrap_watch(tokens, wrappers),
        "caffeinate" | "doas" => unwrap_simple_prefix(tokens, wrappers),
        _ => vec![tokens.to_vec()],
    }
}

/// Unwrap sudo command
/// sudo [-u user] [-g group] [-E] [-H] [-P] [-S] command args...
fn unwrap_sudo(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    let mut idx = 1;

    while idx < tokens.len() {
        let token = &tokens[idx];

        // Skip sudo options
        if token.starts_with('-') {
            // Options that take an argument
            if matches!(
                token.as_str(),
                "-u" | "--user" | "-g" | "--group" | "-C" | "--close-from" | "-h" | "--host"
            ) {
                idx += 2; // Skip option and its argument
            } else {
                idx += 1; // Skip single option
            }
        } else {
            // Found the actual command
            let remaining: Vec<String> = tokens[idx..].to_vec();
            return unwrap_tokens(&remaining, wrappers);
        }
    }

    Vec::new()
}

/// Unwrap timeout command
/// timeout [options] duration command args...
fn unwrap_timeout(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    let mut idx = 1;

    while idx < tokens.len() {
        let token = &tokens[idx];

        if token.starts_with('-') {
            // Options that take an argument
            if matches!(token.as_str(), "-s" | "--signal" | "-k" | "--kill-after") {
                idx += 2;
            } else {
                idx += 1;
            }
        } else {
            // First non-option is the duration, skip it
            idx += 1;
            if idx < tokens.len() {
                let remaining: Vec<String> = tokens[idx..].to_vec();
                return unwrap_tokens(&remaining, wrappers);
            }
            break;
        }
    }

    Vec::new()
}

/// Unwrap env command
/// env [VAR=val...] command args...
fn unwrap_env(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    let mut idx = 1;

    while idx < tokens.len() {
        let token = &tokens[idx];

        if token.starts_with('-') {
            // Skip options
            if matches!(token.as_str(), "-u" | "--unset") {
                idx += 2;
            } else {
                idx += 1;
            }
        } else if token.contains('=') {
            // Skip VAR=val assignments
            idx += 1;
        } else {
            // Found the actual command
            let remaining: Vec<String> = tokens[idx..].to_vec();
            return unwrap_tokens(&remaining, wrappers);
        }
    }

    Vec::new()
}

/// Unwrap simple prefix commands (nice, nohup, etc.)
/// These just take optional flags then the command
fn unwrap_simple_prefix(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    let mut idx = 1;

    while idx < tokens.len() {
        let token = &tokens[idx];

        if token.starts_with('-') {
            // nice -n N, ionice -c N, etc.
            if matches!(token.as_str(), "-n" | "-c" | "-p") {
                idx += 2;
            } else {
                idx += 1;
            }
        } else {
            let remaining: Vec<String> = tokens[idx..].to_vec();
            return unwrap_tokens(&remaining, wrappers);
        }
    }

    Vec::new()
}

/// Unwrap xargs command
/// xargs [options] [command [initial-args]]
fn unwrap_xargs(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    let mut idx = 1;

    while idx < tokens.len() {
        let token = &tokens[idx];

        if token.starts_with('-') {
            // Options that take an argument
            if matches!(
                token.as_str(),
                "-n" | "-L" | "-I" | "-E" | "-s" | "-P" | "-d" | "-a"
            ) {
                idx += 2;
            } else {
                idx += 1;
            }
        } else {
            // Found the command xargs will execute
            let remaining: Vec<String> = tokens[idx..].to_vec();
            return unwrap_tokens(&remaining, wrappers);
        }
    }

    Vec::new()
}

/// Unwrap watch command
/// watch [options] command
fn unwrap_watch(tokens: &[String], wrappers: &HashSet<&str>) -> Vec<Vec<String>> {
    let mut idx = 1;

    while idx < tokens.len() {
        let token = &tokens[idx];

        if token.starts_with('-') {
            // Options that take an argument
            if matches!(token.as_str(), "-n" | "-d" | "--interval" | "--differences") {
                idx += 2;
            } else {
                idx += 1;
            }
        } else {
            // Found the command
            let remaining: Vec<String> = tokens[idx..].to_vec();
            return unwrap_tokens(&remaining, wrappers);
        }
    }

    Vec::new()
}

/// A program that runs the command given in its arguments, and the options that can come before
/// that command.
struct Wrapper {
    names: &'static [&'static str],
    /// Short options without a value.
    flags: &'static str,
    /// Short options with a value, attached (`-oL`) or in the next word (`-o L`).
    valued: &'static str,
    long_flags: &'static [&'static str],
    long_valued: &'static [&'static str],
    /// Operands before the command, such as the duration of `timeout`.
    operands: usize,
}

const PLAIN: Wrapper = Wrapper {
    names: &[],
    flags: "",
    valued: "",
    long_flags: &[],
    long_valued: &[],
    operands: 0,
};

/// Looked through by [`resolve`]. Options are those of GNU, util-linux, BSD and macOS together.
/// Only programs whose job is to run one other command belong here, not those that can also do
/// it (`find -exec`, `ssh`, `docker run`, `uv run`).
const WRAPPERS: &[Wrapper] = &[
    // shell builtins, and zsh's precommand modifiers
    Wrapper {
        names: &["builtin", "noglob", "nocorrect"],
        ..PLAIN
    },
    Wrapper {
        names: &["command"],
        flags: "pvV",
        ..PLAIN
    },
    Wrapper {
        names: &["exec"],
        flags: "cl",
        valued: "a",
        ..PLAIN
    },
    Wrapper {
        names: &["env", "genv"],
        flags: "i0v",
        valued: "uCaPLU",
        long_flags: &[
            "ignore-environment",
            "null",
            "debug",
            "block-signal",
            "default-signal",
            "ignore-signal",
            "list-signal-handling",
        ],
        long_valued: &["unset", "chdir", "argv0"],
        ..PLAIN
    },
    Wrapper {
        names: &["sudo"],
        flags: "ABbEeHiKklNnPSsVv",
        valued: "CDghpRrTtUu",
        long_flags: &[
            "askpass",
            "background",
            "bell",
            "login",
            "no-update",
            "non-interactive",
            "preserve-env",
            "preserve-groups",
            "reset-timestamp",
            "set-home",
            "shell",
            "stdin",
        ],
        long_valued: &[
            "chdir",
            "chroot",
            "close-from",
            "command-timeout",
            "group",
            "host",
            "other-user",
            "prompt",
            "role",
            "type",
            "user",
        ],
        ..PLAIN
    },
    Wrapper {
        names: &["doas"],
        flags: "Lns",
        valued: "aCu",
        ..PLAIN
    },
    Wrapper {
        names: &["stdbuf", "gstdbuf"],
        valued: "ioe",
        long_valued: &["input", "output", "error"],
        ..PLAIN
    },
    Wrapper {
        names: &["timeout", "gtimeout"],
        flags: "fpv",
        valued: "ks",
        long_flags: &["foreground", "preserve-status", "verbose"],
        long_valued: &["kill-after", "signal"],
        operands: 1,
    },
    Wrapper {
        names: &["nice", "gnice"],
        valued: "n",
        long_valued: &["adjustment"],
        ..PLAIN
    },
    Wrapper {
        names: &["nohup", "gnohup"],
        ..PLAIN
    },
    Wrapper {
        names: &["time", "gtime"],
        flags: "ahlpqv",
        valued: "fo",
        long_flags: &["append", "portability", "quiet", "verbose"],
        long_valued: &["format", "output"],
        ..PLAIN
    },
    Wrapper {
        names: &["xargs", "gxargs"],
        // GNU -e, -i and -l take a value only when it is attached; see `skip_cluster`
        flags: "0eiloprtx",
        valued: "adEIJLnPRSs",
        long_flags: &[
            "eof",
            "exit",
            "interactive",
            "max-lines",
            "no-run-if-empty",
            "null",
            "open-tty",
            "replace",
            "verbose",
        ],
        long_valued: &[
            "arg-file",
            "delimiter",
            "max-args",
            "max-chars",
            "max-procs",
            "process-slot-var",
        ],
        ..PLAIN
    },
    Wrapper {
        names: &["setsid"],
        flags: "cfw",
        long_flags: &["ctty", "fork", "wait"],
        ..PLAIN
    },
    Wrapper {
        names: &["ionice"],
        flags: "t",
        valued: "cnpPu",
        long_flags: &["ignore"],
        long_valued: &["class", "classdata", "pid", "pgid", "uid"],
        ..PLAIN
    },
    Wrapper {
        names: &["chrt"],
        flags: "abdfimoprRv",
        valued: "DPT",
        long_flags: &[
            "all-tasks",
            "batch",
            "deadline",
            "fifo",
            "idle",
            "other",
            "reset-on-fork",
            "rr",
            "verbose",
        ],
        long_valued: &["sched-deadline", "sched-period", "sched-runtime"],
        operands: 1,
    },
    Wrapper {
        names: &["taskset"],
        flags: "acp",
        long_flags: &["all-tasks", "cpu-list"],
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        names: &["flock"],
        flags: "eFnosux",
        valued: "Ew",
        long_flags: &[
            "close",
            "exclusive",
            "no-fork",
            "nonblock",
            "shared",
            "unlock",
            "verbose",
        ],
        long_valued: &["conflict-exit-code", "timeout"],
        operands: 1,
    },
    Wrapper {
        names: &["chroot", "gchroot"],
        flags: "n",
        valued: "gGu",
        long_flags: &["skip-chdir"],
        long_valued: &["groups", "userspec"],
        operands: 1,
    },
    Wrapper {
        names: &["strace"],
        flags: "cCdDfFhiknNqrtTvVwxyYzZ",
        valued: "abeEIoOpPsSuUX",
        ..PLAIN
    },
    Wrapper {
        names: &["unbuffer"],
        flags: "p",
        ..PLAIN
    },
    Wrapper {
        names: &["watch"],
        flags: "bcCdegprtwx",
        valued: "nq",
        long_flags: &[
            "beep",
            "chgexit",
            "color",
            "differences",
            "errexit",
            "exec",
            "no-color",
            "no-rerun",
            "no-title",
            "no-wrap",
            "precise",
        ],
        long_valued: &["equexit", "interval"],
        ..PLAIN
    },
    Wrapper {
        names: &["caffeinate"],
        flags: "dimsu",
        valued: "tw",
        ..PLAIN
    },
    Wrapper {
        names: &["arch"],
        flags: "c",
        valued: "de",
        long_flags: &["arm64", "arm64e", "i386", "x86_64", "x86_64h"],
        ..PLAIN
    },
    Wrapper {
        names: &["busybox", "toybox"],
        ..PLAIN
    },
];

/// What a command runs once wrappers are looked through.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Resolved {
    /// Lower-cased file names of the programs it may run: one as a rule, none when it runs
    /// nothing (`command -v python3`), several when an option of a wrapper is not known.
    pub(crate) names: Vec<String>,
    /// It may run a program the text does not name (`"$X"`, `rub?`).
    pub(crate) unknown: bool,
    /// The arguments of that one program.
    pub(crate) args: Vec<Word>,
}

/// What follows the options of a wrapper.
enum Next {
    Command,
    /// It runs nothing, or a shell of its own (`sudo -s`).
    Nothing,
    Shell,
    /// An option that is not known, so the command may start at any later word.
    Unclear,
}

/// Find the program that `words`, one simple command, runs. Looks through nested wrappers.
///
/// Never guesses: a program it cannot name makes the result `unknown`, and an option it does
/// not know makes every later word a candidate.
pub(crate) fn resolve(words: Vec<Word>) -> Resolved {
    let mut words = VecDeque::from(words);
    while let Some(word) = words.pop_front() {
        let Some(name) = word.program_name() else {
            return Resolved {
                unknown: true,
                ..Resolved::default()
            };
        };
        let Some(wrapper) = WRAPPERS.iter().find(|w| w.names.contains(&name.as_str())) else {
            return Resolved {
                names: vec![name],
                unknown: false,
                args: words.into(),
            };
        };
        match wrapper.skip_options(&mut words) {
            Next::Command => {}
            Next::Nothing => break,
            Next::Shell => {
                return Resolved {
                    names: vec!["sh".to_string()],
                    ..Resolved::default()
                }
            }
            Next::Unclear => {
                return Resolved {
                    unknown: words.iter().any(Word::hides_program),
                    names: words
                        .iter()
                        // `env -S 'python3 -u'` keeps the program inside one word
                        .flat_map(|w| w.text.split_whitespace().map(Word::parse))
                        .filter_map(|w| w.program_name())
                        .collect(),
                    args: Vec::new(),
                };
            }
        }
    }
    Resolved::default()
}

impl Wrapper {
    fn is(&self, name: &str) -> bool {
        self.names[0] == name
    }

    /// Drop the wrapper's own options and operands from the front of `words`.
    fn skip_options(&self, words: &mut VecDeque<Word>) -> Next {
        let mut shell = false;
        let mut options = true;
        while let Some(word) = words.front() {
            let text = word.text.clone();
            let assignment = match self.names[0] {
                "env" => text.contains('=') && !text.starts_with('-'),
                "sudo" => text.contains('=') && !text.starts_with(['-', '/']),
                // the shell keyword, which has the whole command after it
                "time" => is_assignment(&text),
                _ => false,
            };
            if !assignment && !(options && text.starts_with('-')) {
                break;
            }
            words.pop_front();
            if assignment || (text == "-" && self.is("env")) {
                continue;
            }
            if text == "--" {
                options = false;
                continue;
            }
            // `nice -5`, `arch -64`
            let body = text.trim_start_matches('-');
            if !body.is_empty() && body.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let known = match text.strip_prefix("--") {
                Some(long) => self.skip_long(long, words),
                None => self.long_flags.contains(&body) || self.skip_cluster(body, words),
            };
            if !known {
                return Next::Unclear;
            }
            let short =
                |letters: &str| !text.starts_with("--") && text.contains(|c| letters.contains(c));
            if self.is("command") && short("vV") {
                return Next::Nothing;
            }
            shell |= match self.names[0] {
                "sudo" => short("si") || matches!(text.as_str(), "--shell" | "--login"),
                "doas" => short("s"),
                _ => false,
            };
        }
        for _ in 0..self.operands {
            words.pop_front();
        }
        match (words.is_empty(), shell) {
            (false, _) => Next::Command,
            (true, true) => Next::Shell,
            (true, false) => Next::Nothing,
        }
    }

    /// Handle `--long`, given without the dashes, and drop its value from `words`. False when the
    /// option is not known.
    fn skip_long(&self, long: &str, words: &mut VecDeque<Word>) -> bool {
        let (name, value) = match long.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (long, None),
        };
        // getopt accepts any unambiguous abbreviation: `env --split=…`
        let abbreviates = |full: &str| !name.is_empty() && full.starts_with(name);
        if self.is("env") && abbreviates("split-string") {
            return self.split_string(value.unwrap_or_default(), words);
        }
        if value.is_some() || self.long_flags.contains(&name) {
            return true;
        }
        if self.long_valued.iter().any(|f| abbreviates(f)) {
            words.pop_front();
            return true;
        }
        self.long_flags.iter().any(|f| abbreviates(f))
    }

    /// Handle `-abc`, given without the dash: flags, then maybe one option with a value.
    fn skip_cluster(&self, cluster: &str, words: &mut VecDeque<Word>) -> bool {
        for (i, c) in cluster.char_indices() {
            let value = &cluster[i + c.len_utf8()..];
            if c == 'S' && self.is("env") {
                return self.split_string(value, words);
            }
            if self.valued.contains(c) {
                if value.is_empty() {
                    words.pop_front();
                }
                return true;
            }
            if !self.flags.contains(c) {
                return false;
            }
            if self.is("xargs") && "eil".contains(c) {
                return true;
            }
        }
        !cluster.is_empty()
    }

    /// `env -S value`: put the words of `value` (the next word, when empty) in front of `words`.
    fn split_string(&self, value: &str, words: &mut VecDeque<Word>) -> bool {
        let value = match value {
            "" => words.pop_front().map_or(String::new(), |w| w.text),
            _ => value.to_string(),
        };
        let split = split_for_env(&value).unwrap_or_else(|| vec![Word::unknown()]);
        for word in split.into_iter().rev() {
            words.push_front(word);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_wrappers() -> Vec<String> {
        DEFAULT_WRAPPERS.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_unwrap_sudo() {
        let wrappers = default_wrappers();

        let result = unwrap_command("sudo rm -rf /", &wrappers);
        assert_eq!(result, vec!["rm -rf /"]);

        let result = unwrap_command("sudo -u root rm -rf /", &wrappers);
        assert_eq!(result, vec!["rm -rf /"]);

        let result = unwrap_command("sudo -E -H ls -la", &wrappers);
        assert_eq!(result, vec!["ls -la"]);
    }

    #[test]
    fn test_unwrap_timeout() {
        let wrappers = default_wrappers();

        let result = unwrap_command("timeout 30 rm -rf /", &wrappers);
        assert_eq!(result, vec!["rm -rf /"]);

        let result = unwrap_command("timeout -s KILL 60 command arg", &wrappers);
        assert_eq!(result, vec!["command arg"]);
    }

    #[test]
    fn test_unwrap_env() {
        let wrappers = default_wrappers();

        let result = unwrap_command("env VAR=val command arg", &wrappers);
        assert_eq!(result, vec!["command arg"]);

        let result = unwrap_command("env -i PATH=/bin command", &wrappers);
        assert_eq!(result, vec!["command"]);
    }

    #[test]
    fn test_unwrap_nested() {
        let wrappers = default_wrappers();

        let result = unwrap_command("sudo timeout 30 rm -rf /", &wrappers);
        assert_eq!(result, vec!["rm -rf /"]);

        let result = unwrap_command("sudo nice -n 10 nohup command arg", &wrappers);
        assert_eq!(result, vec!["command arg"]);
    }

    #[test]
    fn test_unwrap_no_wrapper() {
        let wrappers = default_wrappers();

        let result = unwrap_command("rm -rf /", &wrappers);
        assert_eq!(result, vec!["rm -rf /"]);

        let result = unwrap_command("git status", &wrappers);
        assert_eq!(result, vec!["git status"]);
    }

    #[test]
    fn test_unwrap_nohup() {
        let wrappers = default_wrappers();

        let result = unwrap_command("nohup command arg &", &wrappers);
        assert_eq!(result, vec!["command arg &"]);
    }

    #[test]
    fn test_unwrap_xargs() {
        let wrappers = default_wrappers();

        let result = unwrap_command("xargs rm -f", &wrappers);
        assert_eq!(result, vec!["rm -f"]);

        let result = unwrap_command("xargs -n 1 echo", &wrappers);
        assert_eq!(result, vec!["echo"]);
    }

    /// Names `source` resolves to, joined, with `?` when the program is not known.
    fn resolved(source: &str) -> String {
        let words = source.split_whitespace().map(Word::parse).collect();
        let r = resolve(words);
        let unknown = r.unknown.then(|| "?".to_string());
        let names: Vec<_> = r.names.into_iter().chain(unknown).collect();
        names.join(" ")
    }

    #[test]
    fn test_resolve_finds_the_program_behind_options() {
        for (source, program) in [
            ("ruby -e x", "ruby"),
            ("command -p ruby", "ruby"),
            ("command -v ruby", ""),
            ("command -pV ruby", ""),
            ("exec", ""),
            ("exec -a node ruby", "ruby"),
            ("exec -la node ruby", "ruby"),
            ("exec -anode ruby", "ruby"),
            ("env -u node ruby", "ruby"),
            ("env -- A=1 ruby", "ruby"),
            ("env A=1", ""),
            ("env --chdir node ruby", "ruby"),
            ("env --ignore-environment ruby", "ruby"),
            ("env --default-signal ruby", "ruby"),
            ("sudo -u node -g node A=1 ruby", "ruby"),
            ("sudo --preserve-env=PATH ruby", "ruby"),
            ("sudo /a=b/ruby", "ruby"),
            ("sudo -s", "sh"),
            ("sudo -s ruby", "ruby"),
            ("sudo -v", ""),
            ("timeout -s 9 5 ruby", "ruby"),
            ("timeout node ruby", "ruby"),
            ("nice -5 ruby", "ruby"),
            ("xargs -i ruby", "ruby"),
            ("xargs -i{} ruby", "ruby"),
            ("xargs -I {} ruby", "ruby"),
            ("arch -x86_64 -e A=1 ruby", "ruby"),
            ("sudo env nice ruby", "ruby"),
            ("command -- -x", "?"),
        ] {
            assert_eq!(resolved(source), program, "{source}");
        }
    }

    #[test]
    fn test_resolve_takes_every_word_after_an_unknown_option() {
        assert_eq!(resolved("stdbuf --new L ruby x"), "l ruby x");
        assert_eq!(resolved("stdbuf -z L ruby"), "l ruby");
        assert_eq!(resolved("stdbuf -\"$X\" ruby \"$Y\""), "ruby ?");
    }

    #[test]
    fn test_resolve_survives_many_nested_wrappers() {
        let n = 50_000;
        assert_eq!(resolved(&("env ".repeat(n) + "ruby")), "ruby");
        assert_eq!(resolved(&("env -S x=1 ".repeat(n) + "ruby")), "ruby");
    }
}
