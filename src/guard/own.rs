use super::Guard;
use crate::time;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

pub const CHECK: &str = "Guard";

const AWAY: i64 = 5;
const LONG_AWAY: i64 = 60;

pub fn boot() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

const UPDATE: f64 = 20.0;

#[derive(Default)]
pub struct Own {
    program: Option<(PathBuf, u64)>,
    replaced: Option<f64>,
    deaf: Option<f64>,
    seen: Option<(i64, i64, u64)>,
}

impl Own {
    pub fn started(&mut self, g: &mut Guard) {
        let program = std::env::current_exe().ok();
        self.program = program.and_then(|p| fs::metadata(&p).ok().map(|m| (p, m.ino())));
        let boot = boot();
        if g.log.memory.get("state", "running") == Some(&boot) {
            g.report_again(CHECK, "The guard was ended without warning. What happened meanwhile may have gone unnoticed".into());
        }
        let stopped = g.log.memory.get("state", "off").map(String::from);
        let stopped = stopped.as_deref().and_then(|t| t.split_once(' ')).filter(|s| s.0 == boot);
        let update = self.program.as_ref().map(|p| p.1.to_string());
        let same = update.as_deref() == g.log.memory.get("state", "program");
        if let Some(program) = &update {
            g.log.memory.set("state", "program", program);
        }
        let briefly = stopped.and_then(|s| s.1.parse::<i64>().ok()).is_some_and(|t| time::now() - t < AWAY);
        if briefly && same {
            g.note(CHECK, &format!("restarted {}", time::now()), "The guard was restarted, though it wasn't updated".into());
        }
        if let Some(away) = stopped.and_then(|s| s.1.parse::<i64>().ok()).map(|t| time::now() - t).filter(|a| *a >= AWAY) {
            let text = format!("The guard was switched off for {away} s, without a restart of the computer");
            match away < LONG_AWAY {
                true => g.note(CHECK, &format!("off {}", time::now()), text),
                false => g.report_again(CHECK, text),
            };
        }
        g.log.memory.set("state", "running", &boot);
        let _ = g.log.memory.save();
    }

    pub fn stopped(&mut self, g: &mut Guard) {
        g.log.memory.remove("state", "running");
        g.log.memory.set("state", "off", &format!("{} {}", boot(), time::now()));
    }

    pub fn check_program(&mut self, g: &mut Guard) {
        let Some((path, was)) = &self.program else { return };
        if fs::metadata(path).is_ok_and(|m| m.ino() == *was) {
            self.replaced = None;
        } else if time::awake() - *self.replaced.get_or_insert_with(time::awake) >= UPDATE {
            g.report(CHECK, &format!("program {was}"), format!("{} was replaced without Rasd being restarted. If you updated it, restart Rasd", path.display()));
        }
    }

    pub fn check_disguises(&mut self, g: &mut Guard) {
        for pid in super::programs::pids().unwrap_or_default() {
            let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let name = line.split(|b| *b == 0).next().unwrap_or_default();
            if name.starts_with(b"[")
                && name.ends_with(b"]")
                && let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe"))
            {
                let name = String::from_utf8_lossy(name);
                let text = format!("{} goes by the name {name}, like a part of the kernel", exe.display());
                g.report(CHECK, &format!("disguise {} {name}", exe.display()), text);
            }
        }
        for line in fs::read_to_string("/proc/self/mountinfo").unwrap_or_default().lines() {
            let at = line.split(' ').nth(4).and_then(|at| at.strip_prefix("/proc/"));
            if at.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
                let pid = at.unwrap_or_default();
                g.report(CHECK, &format!("covered {pid}"), format!("Something is mounted over /proc/{pid}, which hides what process {pid} is"));
            }
        }
    }

    pub fn check_list(&mut self, g: &mut Guard) {
        let path = g.log.dir().join("findings");
        let meta = fs::metadata(&path).ok();
        let now = meta.as_ref().map(|m| (m.ctime(), m.ctime_nsec(), m.len()));
        if now.is_some() && now == self.seen {
            return;
        }
        self.seen = now;
        let data = super::log::read_file(&path).unwrap_or_default();
        let before = g.log.memory.get("state", "list").and_then(|v| v.split_once(' ')).and_then(|(n, p)| Some((n.parse::<usize>().ok()?, p.to_string())));
        if let Some((len, old)) = before {
            let kept = |d: &[u8]| d.get(..len).is_some_and(|d| super::startup::hash(d) == old);
            let older = super::log::read_file(&g.log.dir().join("findings.old")).unwrap_or_default();
            if !kept(&data) && !kept(&older) {
                g.report_again(CHECK, "The list of alerts was changed or emptied by something other than Rasd. The journal still has them".into());
                return self.remember(g);
            }
        }
        self.remember(g);
    }

    fn remember(&mut self, g: &mut Guard) {
        let data = super::log::read_file(&g.log.dir().join("findings")).unwrap_or_default();
        g.log.memory.set("state", "list", &format!("{} {}", data.len(), super::startup::hash(&data)));
    }

    pub fn check_part(&mut self, g: &mut Guard, dir: &std::path::Path) {
        const LOADER: &str = "/usr/local/bin/rasd-setup";
        let number = |p: &std::path::Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino(), m.ctime()));
        let Some((part, loader)) = number(dir).zip(number(LOADER.as_ref())) else { return };
        let part = format!("{} {}.{}.{}", boot(), part.0, part.1, part.2);
        let loader = format!("{}.{}", loader.1, loader.2);
        let before = |k: &str| g.log.memory.get("state", k).map(String::from);
        let (was, by) = (before("part"), before("loader"));
        if was.as_ref() == Some(&part) {
            return;
        }
        if was.is_some_and(|w| w.starts_with(&boot())) && by.as_ref() == Some(&loader) {
            g.note(CHECK, &format!("part {part}"), "Rasd's part in the kernel was restarted, though it wasn't updated".into());
        }
        g.log.memory.set("state", "part", &part);
        g.log.memory.set("state", "loader", &loader);
    }

    pub fn kernel(&mut self, g: &mut Guard, there: bool) {
        let boot = boot();
        if there {
            self.deaf = None;
            g.log.memory.set("state", "kernel", &boot);
        } else if g.log.memory.get("state", "kernel") == Some(&boot)
            && time::awake() - *self.deaf.get_or_insert_with(time::awake) >= UPDATE
        {
            g.report_again(CHECK, "Rasd's part in the kernel was switched off. Until it is back, short programs and connections go unseen".into());
            g.log.memory.remove("state", "kernel");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_of_an_altered_list() {
        let mut g = Guard::for_test("own-list");
        let list = g.log.dir().join("findings");
        let mut own = Own::default();
        g.report_again("x", "first".into());
        own.check_list(&mut g);
        g.report_again("x", "second".into());
        own.check_list(&mut g);
        assert_eq!(g.found().len(), 2);
        fs::rename(&list, list.with_extension("old")).unwrap();
        g.report_again("x", "third".into());
        own.check_list(&mut g);
        assert_eq!(g.found().len(), 3);
        fs::write(&list, "").unwrap();
        own.check_list(&mut g);
        own.check_list(&mut g);
        assert!(g.found().pop().unwrap().starts_with("The list of alerts was changed"));
        assert_eq!(g.found().iter().filter(|f| f.starts_with("The list")).count(), 1);
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }

    #[test]
    fn tells_of_being_killed_and_of_the_kernel_part() {
        let mut g = Guard::for_test("own-kill");
        let mut own = Own::default();
        own.started(&mut g);
        own.stopped(&mut g);
        own.started(&mut g);
        assert!(g.found().is_empty());
        own.started(&mut g);
        assert!(g.found()[0].starts_with("The guard was ended"));
        own.kernel(&mut g, false);
        own.kernel(&mut g, true);
        own.kernel(&mut g, false);
        assert_eq!(g.found().len(), 1);
        own.deaf = Some(time::awake() - UPDATE);
        own.kernel(&mut g, false);
        own.kernel(&mut g, false);
        assert_eq!(g.found().len(), 2);
        assert_eq!(g.unnamed(), [""; 0]);
        let _ = fs::remove_dir_all(g.log.dir().parent().unwrap());
    }
}
