//! Writes down what would have been paused, without pausing anything, so that somebody can see how
//! often that would happen, and whether it would have come in time.

use super::{Finding, Guard, programs};
use crate::{say, time};
use std::collections::HashMap;
use std::fs;

/// The processes that were started by one that is to be paused, and it itself.
fn family(pid: i32) -> Vec<i32> {
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    for p in programs::pids().unwrap_or_default() {
        if let Some(parent) = programs::parent(p) {
            children.entry(parent).or_default().push(p);
        }
    }
    let mut all = vec![pid];
    let mut at = 0;
    while at < all.len() {
        all.extend(children.get(&all[at]).into_iter().flatten().copied());
        at += 1;
    }
    all
}

/// What pausing a process would have come to. Without root, only those of one's own that run under
/// the user's service manager can be paused.
fn outcome(pid: i32) -> String {
    let Ok(cgroup) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else { return "Too late to pause".into() };
    // SAFETY: this can't fail.
    let user = unsafe { libc::getuid() };
    if programs::uid(pid) != Some(user) || !cgroup.contains(&format!("/user@{user}.service/")) {
        return "Couldn't pause without root".into();
    }
    match family(pid).len() {
        1 => "Would have paused 1 process".into(),
        n => format!("Would have paused {n} processes"),
    }
}

impl Guard {
    /// Called while the process behind a sign that is strong enough is blamed.
    pub(super) fn would_pause(&mut self, check: &str, text: &str) {
        let Some(pid) = self.suspect.as_ref().map(|s| s.pid) else { return };
        let started = self.suspect.as_ref().and_then(|s| s.start);
        // Another process can have the id by now.
        let now = programs::started(pid);
        let runs = now.is_some() && started.is_none_or(|s| now.is_some_and(|n| n.abs_diff(s) <= 1));
        // Once per process.
        let key = format!("{} {pid} {}", super::boot(), started.or(now).unwrap_or(0));
        if self.log.memory.get("paused", &key).is_some() {
            return;
        }
        let what = if runs { outcome(pid) } else { "Too late to pause".into() };
        match self.log.add_pause(&Finding { ts: time::now(), check: check.into(), text: format!("{what}: {text}") }) {
            Ok(_) => self.log.memory.remember("paused", &key, time::now()),
            Err(e) => say(&format!("can't write down what would have been paused: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::cause::Suspect;
    use super::super::paused;
    use super::*;
    use std::process::Command;

    #[test]
    fn writes_down_what_it_would_have_paused() {
        let mut g = Guard::for_test("pause");
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        g.blaming(Suspect::of(pid), |g| {
            g.would_pause("x", "a");
            g.would_pause("x", "a");
        });
        child.kill().unwrap();
        child.wait().unwrap();
        g.blaming(Suspect::of(pid), |g| g.would_pause("x", "b"));
        let all = paused(g.log.dir().parent().unwrap()).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].text.ends_with(": a") && !all[0].text.starts_with("Too late"));
        assert_eq!(all[1].text, "Too late to pause: b");
        assert!(g.found().is_empty());
    }
}
