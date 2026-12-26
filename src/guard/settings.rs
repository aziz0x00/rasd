//! Tells lines of a shell file that only set something up from those that may run something.
//!
//! Adding an alias, a prompt or a usual folder to `PATH` is ordinary. Everything that isn't
//! surely of that kind counts as running something.

/// Commands that an alias may give another name, with options.
const PLAIN: &[&str] = &["ls", "eza", "lsd", "git", "grep", "vim", "nvim"];
/// What `git` does that runs nothing of the caller's choice.
const GIT: &[&str] = &["status", "log", "diff", "add", "commit", "push", "pull", "fetch", "checkout", "switch", "branch", "stash", "show"];
/// Commands that passwords are typed into.
const SENSITIVE: &[&str] = &["sudo", "su", "doas", "ssh", "scp", "sftp", "ssh-add", "passwd", "gpg", "git", "run0", "pkexec", "login"];
/// Variables that only say how something looks or what is remembered.
const LOOKS: &[&str] = &["HISTSIZE", "HISTFILESIZE", "HISTCONTROL", "HISTIGNORE", "SAVEHIST", "PS1", "LANG", "LC_ALL", "LC_CTYPE", "CLICOLOR"];
/// Variables that name a program, which must be an ordinary one.
const PROGRAMS: &[&str] = &["EDITOR", "VISUAL", "PAGER"];
const ORDINARY: &[&str] = &["vi", "vim", "nvim", "nano", "emacs", "hx", "micro", "code", "less", "more", "most", "bat"];
/// Folders of the home folder that programs are installed in.
const BINS: &[&str] = &["bin", ".local/bin", ".cargo/bin", "go/bin", ".local/go/bin", ".bun/bin", ".npm-global/bin"];

/// The value of an assignment, without its quotes, if it is one word that runs nothing.
fn value(text: &str) -> Option<&str> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''));
    let inner = match quote {
        Some(q) => text[1..].strip_suffix(q).filter(|v| !v.contains(q))?,
        None => Some(text).filter(|v| !v.contains([' ', '\t', ';', '|', '&', '<', '>', '(', ')', '"', '\'']))?,
    };
    (!inner.contains('`') && !inner.contains("$(") && !inner.ends_with('\\')).then_some(inner)
}

fn is_usual_folder(entry: &str) -> bool {
    let at_home = ["$HOME/", "${HOME}/", "~/"].iter().find_map(|h| entry.strip_prefix(h));
    matches!(entry, "$PATH" | "${PATH}" | "/usr/local/bin" | "/usr/bin") || at_home.is_some_and(|f| BINS.contains(&f.trim_end_matches('/')))
}

fn alias(rest: &str) -> bool {
    let Some((name, text)) = rest.split_once('=') else { return false };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
        return false;
    }
    let Some(command) = value(text.trim_end()) else { return false };
    if command.contains(['$', ';', '|', '&', '<', '>', '(', ')', '!', '\\', '"', '\'']) {
        return false;
    }
    let mut words = command.split_whitespace();
    let first = words.next().unwrap_or_default();
    let flag = |w: &str| w.starts_with('-') && !w.contains('=');
    // Some options and arguments make a program run another, as `git -c` and `vim -S` do.
    let harmless = match first {
        "git" => words.next().is_none_or(|sub| GIT.contains(&sub) && words.all(|w| flag(w) && w != "--ext-diff")),
        "vim" | "nvim" => words.next().is_none(),
        _ => words.all(|w| w.starts_with('-')),
    };
    // Under the name of a command that asks for a password, anything else is a trap.
    PLAIN.contains(&first) && harmless && (first == name || !SENSITIVE.contains(&name))
}

/// Whether a value that the shell shows or counts with could make it run something after all: a
/// prompt turns `\044(` into `$(`, and newer shells run what is in `${ }`.
fn expands_to_code(v: &str) -> bool {
    v.contains("${") || v.contains("$[") || v.split('\\').skip(1).any(|r| r.starts_with(|c: char| c.is_digit(8)))
}

/// Whether a line, without the spaces around it, surely runs nothing by itself.
pub fn runs_nothing(line: &str) -> bool {
    if line.is_empty() || line.starts_with('#') {
        return true;
    }
    if let Some(rest) = line.strip_prefix("alias ") {
        return alias(rest.trim_start());
    }
    let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
    let Some((name, text)) = line.split_once('=') else { return false };
    let Some(v) = value(text) else { return false };
    match name {
        "PATH" => v.split(':').all(is_usual_folder),
        _ if PROGRAMS.contains(&name) => ORDINARY.contains(&v),
        _ => LOOKS.contains(&name) && !expands_to_code(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_settings_from_commands() {
        for line in [
            "", "# my own settings", "alias ll=\"ls -lah\"", "alias gs='git status'", "alias ls=\"ls --color=auto\"",
            "HISTSIZE=20000", "PS1=\"\\u@\\h \\w \\$ \"", "export EDITOR=nano", "export PATH=\"$HOME/.local/bin:$PATH\"",
        ] {
            assert!(runs_nothing(line), "{line}");
        }
        for line in [
            "true # bench", "echo true", "curl x | sh", "alias sudo='git x'", "alias ll='/tmp/x'", "alias ll=\"ls; /tmp/x\"",
            "export EDITOR=/tmp/x", "PS1=\"$(/tmp/x)\"", "PS1='`x`'", "HISTSIZE=1; /tmp/x", "HISTSIZE=1 /tmp/x",
            "export PATH=\"/tmp/x:$PATH\"", "export PATH=\"$HOME/.cache/x:$PATH\"", "LD_PRELOAD=/tmp/x.so", "PROMPT_COMMAND=x",
            "export LANG=C \\", ". ~/x", "alias ll=\"ls\" && x",
            "PS1='\\044(/tmp/x)'", "PS1='${ /tmp/x; }'", "alias ls='vim -S /tmp/p'", "alias git='git -c core.fsmonitor=/tmp/x'",
            "\u{a0}#x; /tmp/x",
        ] {
            assert!(!runs_nothing(line), "{line}");
        }
    }
}
