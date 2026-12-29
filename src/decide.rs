use crate::agent::Mode;
use crate::disks;
use crate::guard::notice::Grade;
use crate::guard::{programs, ways};
use crate::verdict::Verdict;
use std::collections::BTreeMap;

const ONLY_YOU_KNOW: [&str; 4] = [disks::CHECK, programs::FIRMWARE, ways::BLUETOOTH, ways::USB];

pub fn agent_can_judge(check: &str) -> bool {
    !ONLY_YOU_KNOW.contains(&check)
}

pub fn notice_waits(check: &str, strong: bool, agent: bool, too_many: bool) -> bool {
    agent && !strong && (too_many || agent_can_judge(check))
}

pub fn starts_as(gravest: Grade, may_act: bool, may_pause: bool) -> Mode {
    match may_act && gravest > Grade::Plain {
        true if may_pause => Mode::Answers,
        true => Mode::Acts,
        false => Mode::Reads,
    }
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

pub const LEAVE: &str = "leave";

pub fn word(step: Step) -> Option<&'static str> {
    match step {
        Step::Pause => Some("pause"),
        Step::Agent => Some("tools"),
        Step::End | Step::GoOn | Step::Clear => None,
    }
}

pub fn for_agent(can: Can) -> Vec<Step> {
    steps(can).into_iter().filter(|s| word(*s).is_some() && (*s != Step::Pause || can.grave)).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named {
    Step(Step),
    Leave,
    Unfit,
    Quoted,
}

pub fn read_steps(answer: &str, numbers: &[u64], offers: &[(u64, Step)]) -> (String, BTreeMap<u64, Named>) {
    let (mut rest, mut named) = (String::new(), BTreeMap::new());
    let mut only_quoted = Vec::new();
    let about = |said: &str| -> Vec<u64> { said.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).filter(|n| numbers.contains(n)).collect() };
    let fences = || answer.lines().enumerate().filter(|(_, l)| ["```", "~~~"].iter().any(|f| l.trim_start().starts_with(f))).map(|l| l.0);
    let (first, last) = (fences().min(), fences().max());
    let shown = |i: usize| first.is_some_and(|f| i >= f && (first == last || last.is_some_and(|l| i <= l)));
    for (i, line) in answer.lines().enumerate() {
        let quoted = shown(i) || line.starts_with("    ") || line.starts_with('\t');
        let bare = line.trim().trim_start_matches(['*', '#', '-', ' ']).trim_end_matches(['*', '.', ' ']);
        let Some(said) = bare.strip_prefix("STEP ").filter(|_| !quoted) else {
            only_quoted.extend(bare.trim_start_matches(['>', '`', '"', '\'', '*', '#', '-', ' ']).strip_prefix("STEP ").map(about).unwrap_or_default());
            rest += &format!("{line}\n");
            continue;
        };
        let (what, of) = said.split_once(' ').unwrap_or((said, ""));
        for n in about(said) {
            let step = offers.iter().find(|o| o.0 == n && word(o.1) == Some(what)).map(|o| Named::Step(o.1));
            let new = step.or((what == LEAVE).then_some(Named::Leave)).filter(|_| of.parse() == Ok(n)).unwrap_or(Named::Unfit);
            named.entry(n).and_modify(|old| if *old != new { *old = Named::Unfit }).or_insert(new);
        }
    }
    for n in only_quoted {
        named.entry(n).or_insert(Named::Quoted);
    }
    (rest, named)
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
    fn an_agent_gets_only_what_can_be_undone() {
        for i in 0..32 {
            let [held, grave, runs, agent, cleared] = [1, 2, 4, 8, 16].map(|bit| i & bit != 0);
            let got = for_agent(Can { held, grave, runs, agent, cleared });
            assert_eq!(got.contains(&Step::Pause), grave && runs && !held, "{i}");
            assert_eq!(got.contains(&Step::Agent), agent, "{i}");
            assert!(got.iter().all(|s| matches!(s, Step::Pause | Step::Agent)), "{i}: {got:?}");
        }
    }

    #[test]
    fn a_fooled_agent_can_name_only_what_it_was_offered() {
        let offers = [(3, Step::Pause), (3, Step::Agent), (4, Step::Agent)];
        let of = |answer: &str| read_steps(answer, &[3, 4, 5], &offers).1.into_iter().collect::<Vec<_>>();
        assert_eq!(of("STEP pause 3"), [(3, Named::Step(Step::Pause))]);
        assert_eq!(of("- STEP tools 3\n**STEP leave 5**\nSTEP tools 4."), [(3, Named::Step(Step::Agent)), (4, Named::Step(Step::Agent)), (5, Named::Leave)]);
        for bad in ["STEP pause 4", "STEP pause 5", "STEP end 4", "STEP continue 4", "STEP clear 4", "STEP restore 4", "STEP E 4", "STEP 4", "STEP pause 3 and 4", "STEP pause 4; kill 1", "STEP tools 4\nSTEP leave 4"] {
            let got = of(bad);
            assert!(!got.is_empty() && got.iter().all(|g| g.1 == Named::Unfit), "{bad}: {got:?}");
        }
        for none in ["STEP pause 9", "STEP pause", "It says STEP pause 3", "step pause 3", "ASK process 3"] {
            assert!(of(none).is_empty(), "{none}");
        }
        assert_eq!(read_steps("Alert 3: needs you\nIt runs.\nSTEP pause 3\n", &[3], &offers).0, "Alert 3: needs you\nIt runs.\n");
    }

    #[test]
    fn what_an_agent_only_quotes_is_no_choice() {
        for quote in [
            "> STEP leave 3", "`STEP leave 3`", "\"STEP leave 3\"", "    STEP leave 3", "\tSTEP leave 3", "```\nSTEP leave 3\n```", "~~~ text\nSTEP leave 3\n~~~",
            "  ```\nx\n```\nSTEP leave 3\n```\ny\n  ```",
        ] {
            let alone = read_steps(quote, &[3], &[(3, Step::Pause)]);
            assert_eq!(alone.1.into_iter().collect::<Vec<_>>(), [(3, Named::Quoted)], "{quote}");
            assert_eq!(alone.0, format!("{quote}\n"), "you still read it");
            for answer in [format!("{quote}\nSTEP pause 3"), format!("STEP pause 3\n{quote}")] {
                let named = read_steps(&answer, &[3], &[(3, Step::Pause)]).1;
                assert_eq!(named.into_iter().collect::<Vec<_>>(), [(3, Named::Step(Step::Pause))], "{answer}");
            }
        }
        let never_closed = read_steps("```\nSTEP leave 3\nSTEP pause 3", &[3], &[(3, Step::Pause)]);
        assert_eq!(never_closed.1.into_iter().collect::<Vec<_>>(), [(3, Named::Quoted)]);
        let between = read_steps("```\nx\n```\nSTEP leave 3\n```\ny\n```\nSTEP leave 4\n> STEP leave 9\n> It has STEP 3", &[3, 4], &[]);
        assert_eq!(between.1.into_iter().collect::<Vec<_>>(), [(3, Named::Quoted), (4, Named::Leave)]);
    }

    #[test]
    fn who_deals_with_an_alert() {
        assert_eq!(["Disks", "USB devices", "Bluetooth", "Firmware"].map(agent_can_judge), [false; 4]);
        assert_eq!(["Secrets", "Connections", "Startup", "Guard", "Network", "a new check"].map(agent_can_judge), [true; 6]);
        assert!(notice_waits("Startup", false, true, false) && !notice_waits("USB devices", false, true, false));
        assert!(notice_waits("USB devices", false, true, true), "it comes late rather than never");
        assert!(!notice_waits("Startup", true, true, true) && !notice_waits("Startup", false, false, true));
        assert_eq!([Grade::Plain, Grade::Strong, Grade::Urgent].map(|g| starts_as(g, true, false)), [Mode::Reads, Mode::Acts, Mode::Acts]);
        assert_eq!(starts_as(Grade::Urgent, true, true), Mode::Answers, "one quick answer that can pause it comes first");
        assert_eq!(starts_as(Grade::Urgent, false, true), Mode::Reads);
        assert_eq!([Grade::Plain, Grade::Strong, Grade::Urgent].map(|g| starts_as(g, false, false)), [Mode::Reads; 3]);
        let all = [Some(Verdict::NeedsYou), None, Some(Verdict::Handled), Some(Verdict::FalseAlarm)];
        assert_eq!(all.map(|v| takes_over(Mode::Reads, v, true)), [true, true, false, false]);
        assert_eq!(all.map(|v| takes_over(Mode::Answers, v, true)), [true, true, false, false]);
        assert_eq!(all.map(|v| takes_over(Mode::Acts, v, true)), [false; 4]);
        assert_eq!(all.map(|v| takes_over(Mode::Reads, v, false)), [false; 4]);
    }
}
