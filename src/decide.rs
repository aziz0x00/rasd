use crate::agent::Mode;
use crate::disks;
use crate::guard::notice::Grade;
use crate::guard::{programs, ways};
use crate::verdict::Verdict;

const ONLY_YOU_KNOW: [&str; 4] = [disks::CHECK, programs::FIRMWARE, ways::BLUETOOTH, ways::USB];

pub fn agent_can_judge(check: &str) -> bool {
    !ONLY_YOU_KNOW.contains(&check)
}

pub fn notice_waits(check: &str, strong: bool, agent: bool, too_many: bool) -> bool {
    agent && !strong && (too_many || agent_can_judge(check))
}

pub fn starts_as(gravest: Grade, may_act: bool) -> Mode {
    if may_act && gravest > Grade::Plain { Mode::Acts } else { Mode::Reads }
}

pub fn takes_over(looked: Mode, said: Option<Verdict>, may_act: bool) -> bool {
    may_act && looked != Mode::Acts && said.is_none_or(|v| v == Verdict::NeedsYou)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    End,
    GoOn,
    Pause,
    Agent,
    Clear,
}

impl Step {
    pub fn key(self) -> char {
        match self {
            Step::End => 'E',
            Step::GoOn => 'c',
            Step::Pause => 'P',
            Step::Agent => 'a',
            Step::Clear => 'x',
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Can {
    pub held: bool,
    pub grave: bool,
    pub runs: bool,
    pub agent: bool,
    pub cleared: bool,
}

pub fn steps(can: Can) -> Vec<Step> {
    let pause = can.runs && !can.held;
    let all = [
        (Step::End, can.held),
        (Step::GoOn, can.held),
        (Step::Pause, pause && can.grave),
        (Step::Agent, can.agent),
        (Step::Pause, pause && !can.grave),
        (Step::Clear, !can.held && !can.cleared),
    ];
    all.into_iter().filter(|s| s.1).map(|s| s.0).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_the_steps_that_fit() {
        let all = Can { grave: true, runs: true, agent: true, held: false, cleared: false };
        assert_eq!(steps(all), [Step::Pause, Step::Agent, Step::Clear]);
        assert_eq!(steps(Can { grave: false, ..all }), [Step::Agent, Step::Pause, Step::Clear]);
        assert_eq!(steps(Can { held: true, ..all }), [Step::End, Step::GoOn, Step::Agent]);
        assert_eq!(steps(Can { cleared: true, ..all }), [Step::Pause, Step::Agent], "a fooled agent can't take the pause away");
        assert_eq!(steps(Can::default()), [Step::Clear], "there is always a way to do nothing");
    }

    #[test]
    fn who_deals_with_an_alert() {
        assert_eq!(["Disks", "USB devices", "Bluetooth", "Firmware"].map(agent_can_judge), [false; 4]);
        assert_eq!(["Secrets", "Connections", "Startup", "Guard", "Network", "a new check"].map(agent_can_judge), [true; 6]);
        assert!(notice_waits("Startup", false, true, false) && !notice_waits("USB devices", false, true, false));
        assert!(notice_waits("USB devices", false, true, true), "it comes late rather than never");
        assert!(!notice_waits("Startup", true, true, true) && !notice_waits("Startup", false, false, true));
        assert_eq!([Grade::Plain, Grade::Strong, Grade::Urgent].map(|g| starts_as(g, true)), [Mode::Reads, Mode::Acts, Mode::Acts]);
        assert_eq!([Grade::Plain, Grade::Strong, Grade::Urgent].map(|g| starts_as(g, false)), [Mode::Reads; 3]);
        let all = [Some(Verdict::NeedsYou), None, Some(Verdict::Handled), Some(Verdict::FalseAlarm)];
        assert_eq!(all.map(|v| takes_over(Mode::Reads, v, true)), [true, true, false, false]);
        assert_eq!(all.map(|v| takes_over(Mode::Answers, v, true)), [true, true, false, false]);
        assert_eq!(all.map(|v| takes_over(Mode::Acts, v, true)), [false; 4]);
        assert_eq!(all.map(|v| takes_over(Mode::Reads, v, false)), [false; 4]);
    }
}
