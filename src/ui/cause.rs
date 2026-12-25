//! What was saved about the process behind an alert, and where to go from there once it ended.

use super::alerts::Alert;
use super::{Act, Open, Ui, View, pages, when};
use crate::guard::Cause;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// A line of the page.
pub struct Lead {
    /// What it is, or how it hangs in the family.
    pub label: String,
    pub text: String,
    /// Why nothing opens, or what is special about it.
    pub note: &'static str,
    pub go: Option<Go>,
    /// Whether it is one of the family, and not one of the ways on.
    pub kin: bool,
}

#[derive(Clone)]
pub enum Go {
    Process(i32),
    Moment,
    File(PathBuf),
    Address(IpAddr),
}

impl Ui {
    /// The alert whose cause is open.
    pub fn alert_open(&self) -> Option<(&Alert, &Cause)> {
        let Some(Open::Cause(key)) = self.open.last() else { return None };
        let alert = self.alerts.all.iter().find(|a| a.key() == key)?;
        Some((alert, alert.cause.as_ref()?))
    }

    /// Whether this very process is still there.
    fn there(&self, boot: &str, pid: i32, start: Option<u64>) -> bool {
        boot == crate::guard::boot() && start.is_some() && self.live.find(pid).map(|p| p.0) == start
    }

    /// The family of the process from the top, and then the ways on.
    pub fn find_leads(&self) -> Vec<Lead> {
        let Some((alert, cause)) = self.alert_open() else { return Vec::new() };
        let mut out = Vec::new();
        let parents = cause.parents.iter().rev().map(|p| (p.pid, p.start, &p.name));
        for (deep, (pid, start, name)) in parents.chain([(cause.pid, Some(cause.start), &cause.name)]).enumerate() {
            let there = self.there(&cause.boot, pid, start);
            out.push(Lead {
                label: if deep == 0 { String::new() } else { format!("{}└─ ", "   ".repeat(deep - 1)) },
                text: format!("{name} {pid}"),
                note: if there { "" } else { "ended" },
                go: there.then_some(Go::Process(pid)),
                kin: true,
            });
        }
        let mut way = |label: &str, text: String, note, go| out.push(Lead { label: label.into(), text, note, go, kin: false });
        way("History", when::full(alert.ts), "", Some(Go::Moment));
        if let Some(path) = &cause.path {
            if let Some(pid) = self.live.running(path).filter(|p| *p != cause.pid) {
                way("Running now", format!("{} {pid}", cause.name), "", Some(Go::Process(pid)));
            }
            let file = PathBuf::from(path);
            let there = file.is_absolute() && file.symlink_metadata().is_ok();
            way("Program", path.clone(), if there { "" } else { "deleted" }, there.then_some(Go::File(file)));
        }
        if let Some(to) = alert.fact("Address").and_then(|a| a.parse::<SocketAddr>().ok()) {
            way("Address", to.to_string(), "", Some(Go::Address(to.ip())));
        }
        out
    }

    /// The line that something was opened from, or else the first way on.
    pub fn lead_to(&self, open: Option<&Open>) -> usize {
        let from = |l: &Lead| match (&l.go, open) {
            (Some(Go::Process(a)), Some(Open::Process(b, ..))) => a == b,
            (Some(Go::File(a)), Some(Open::File(b))) => a == b,
            (Some(Go::Address(a)), Some(Open::Address(b))) => a == b,
            _ => false,
        };
        self.leads.iter().position(from).or(self.leads.iter().position(|l| !l.kin)).unwrap_or(0)
    }

    /// Goes to the process behind an alert, or to what was saved about it once it ended. Returns
    /// whether the process is known.
    pub fn trace_cause(&mut self, alert: &Alert) -> bool {
        let Some(cause) = &alert.cause else { return false };
        if self.there(&cause.boot, cause.pid, Some(cause.start)) {
            self.act(Act::Process(cause.pid));
        } else {
            self.enter(Open::Cause(alert.key().into()));
            self.line = self.lead_to(None);
        }
        true
    }

    pub fn follow(&mut self) {
        match self.leads.get(self.line).map(|l| (l.go.clone(), l.note)) {
            Some((Some(Go::Process(pid)), _)) => self.act(Act::Process(pid)),
            Some((Some(Go::File(path)), _)) => self.enter(Open::File(path)),
            Some((Some(Go::Address(addr)), _)) => self.act(Act::Address(addr)),
            Some((Some(Go::Moment), _)) => {
                if let Some(alert) = self.alert_open().map(|a| a.0.clone()) {
                    self.show_moment(&alert);
                }
            }
            Some((None, "deleted")) => self.say("Deleted"),
            Some((None, _)) => self.say("Ended"),
            None => {}
        }
    }

    /// Goes to the hour of an alert in the history, with the app that was behind it.
    pub fn show_moment(&mut self, alert: &Alert) {
        let cleared = self.cleared;
        self.show(super::VIEWS.iter().position(|v| v.0 == View::History).unwrap_or(0));
        self.go(alert.ts);
        self.origin = Some((alert.ts, alert.name.clone(), cleared));
        self.prepare();
        let cause = alert.cause.as_ref();
        // What ends within a second counts as a part of what started it.
        let names = [cause.and_then(|c| c.app.as_deref()), Some(&*alert.name), alert.fact("Started by")];
        let parents = cause.into_iter().flat_map(|c| &c.parents).map(|p| &*p.name);
        let place = |name: &str| self.list.iter().position(|a| &*a.0 == name || pages::split_name(&a.0).0 == name);
        if let Some(at) = names.into_iter().flatten().chain(parents).find_map(place) {
            (self.cursor, self.selected) = (at, Some(self.list[at].0.clone()));
            (self.focus, self.held) = (1, true);
        }
    }
}
