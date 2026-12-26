//! The recorder and its files, driven with made-up time.

use rasd::net::counters::{Peer, Talk};
use rasd::row::*;
use rasd::store::*;
use std::fs;
use std::path::PathBuf;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rasd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Dir(dir)
    }
    fn store(&self) -> Store {
        Store::open(&self.0)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 2025-11-14 21:00 UTC.
const START: i64 = 1_763_154_000;

/// Ten seconds in which `app` used one thread and wrote 10 bytes.
fn row(ts: i64, app: &str) -> Row {
    let cols = [10_000, 10_000, 64, 64, 0, 10, 0, 0];
    let mut sys = [0; SYS_COLS];
    sys[..APP_COLS].copy_from_slice(&cols);
    Row { ts, secs: 10, sys, peak_ts: ts, peak_app: Some(app.into()), apps: vec![(app.into(), cols)] }
}

fn record(r: &mut Recorder, from: i64, to: i64) {
    for ts in (from..to).step_by(10) {
        r.push(row(ts, "app")).unwrap();
    }
}

#[test]
fn builds_minutes_and_hours() {
    let dir = Dir::new("tiers");
    let mut r = Recorder::open(dir.store(), START).unwrap();
    record(&mut r, START, START + 2 * 3600 + 70);
    let store = dir.store();
    assert!(store.is_recording());
    let hours = store.range(&HOURS, START, START + 86400).unwrap();
    assert_eq!(hours.len(), 2);
    assert_eq!((hours[0].ts, hours[0].secs), (START, 3600));
    assert_eq!(&*hours[0].apps[0].0, "app");
    // Rounded to within 1.6%.
    assert!(hours[0].apps[0].1[CPU].abs_diff(10_000) < 160);
    assert!(hours[0].apps[0].1[WRITE].abs_diff(3600) < 58);
    assert_eq!(store.range(&MINUTES, START, START + 3600).unwrap().len(), 60);
    // The hour in progress is made from its minutes.
    assert_eq!(store.at(&HOURS, START + 7205).unwrap().unwrap().secs, 60);
    assert!(store.at(&HOURS, START - 1).unwrap().is_none());
    r.close().unwrap();
    assert!(!store.is_recording());
}

#[test]
fn a_restart_loses_nothing() {
    let dir = Dir::new("restart");
    let mut r = Recorder::open(dir.store(), START).unwrap();
    record(&mut r, START, START + 1830);
    assert!(Recorder::open(dir.store(), START).is_err(), "two recorders at once");
    r.close().unwrap();
    // Back within the same minute, then off until long after the hour ended.
    let mut r = Recorder::open(dir.store(), START + 1830).unwrap();
    record(&mut r, START + 1830, START + 2400);
    r.close().unwrap();
    let r = Recorder::open(dir.store(), START + 50_000).unwrap();
    let hours = dir.store().range(&HOURS, START, START + 86400).unwrap();
    assert_eq!(hours.len(), 1);
    assert_eq!(hours[0].secs, 2400);
    r.close().unwrap();
    // Opening again must not write the same hour twice.
    Recorder::open(dir.store(), START + 50_010).unwrap().close().unwrap();
    assert_eq!(dir.store().range(&HOURS, START, START + 86400).unwrap(), hours);
}

#[test]
fn finished_files_shrink_and_old_ones_go() {
    let dir = Dir::new("compact");
    let store = dir.store();
    let mut r = Recorder::open(store.clone(), START).unwrap();
    record(&mut r, START, START + 3600);
    let file = &store.files(&SECONDS).unwrap()[0];
    let (before, rows) = (fs::metadata(file).unwrap().len(), store.range(&SECONDS, START, START + 3000).unwrap());
    record(&mut r, START + 3600, START + 30 * 3600);
    assert_eq!(store.files(&SECONDS).unwrap().len(), 25);
    assert_eq!(store.files(&MINUTES).unwrap().len(), 3);
    let kept = store.files(&SECONDS).unwrap();
    assert!(fs::metadata(&kept[0]).unwrap().len() * 5 < before);
    assert_eq!(rows.len(), 300);
    // A clock that jumps decades ahead must not wipe what is there.
    let future = START + 30 * 365 * 86400;
    record(&mut r, future, future + 120);
    assert_eq!(store.files(&MINUTES).unwrap().len(), 4);
    assert_eq!(store.files(&HOURS).unwrap().len(), 1);
    r.close().unwrap();
}

#[test]
fn damaged_files_are_read_but_never_rewritten() {
    let dir = Dir::new("damage");
    let store = dir.store();
    let mut r = Recorder::open(store.clone(), START).unwrap();
    record(&mut r, START, START + 600);
    r.close().unwrap();
    let file = store.files(&MINUTES).unwrap().remove(0);
    let mut data = fs::read(&file).unwrap();
    data.extend_from_slice(b"RSD\x02 from the future");
    fs::write(&file, &data).unwrap();
    let mut r = Recorder::open(store.clone(), START + 86400).unwrap();
    record(&mut r, START + 86400, START + 86400 + 120);
    r.close().unwrap();
    assert_eq!(fs::read(&file).unwrap(), data);
    assert_eq!(store.range(&MINUTES, START, START + 3600).unwrap().len(), 10);
}

#[test]
fn waits_out_a_disk_that_refuses() {
    let dir = Dir::new("refuse");
    let store = dir.store();
    let mut r = Recorder::open(store.clone(), START).unwrap();
    let minutes = dir.0.join("minutes");
    fs::remove_dir(&minutes).unwrap();
    let failed = (START..START + 300).step_by(10).filter(|ts| r.push(row(*ts, "app")).is_err()).count();
    assert_eq!(failed, 4);
    fs::create_dir(&minutes).unwrap();
    record(&mut r, START + 300, START + 370);
    assert_eq!(store.range(&MINUTES, START, START + 360).unwrap().len(), 6);
    assert_eq!(store.range(&SECONDS, START, START + 360).unwrap().len(), 36);
}

/// Every hour that is stored, as (start, seconds recorded).
fn hours(store: &Store) -> Vec<(i64, u32)> {
    let far = START + 50 * 365 * 86400;
    store.range(&HOURS, 0, far).unwrap().iter().map(|r| (r.ts, r.secs)).collect()
}

#[test]
fn an_empty_hours_file_adds_nothing_twice() {
    let dir = Dir::new("empty");
    let mut r = Recorder::open(dir.store(), START).unwrap();
    record(&mut r, START, START + 3 * 3600 + 60);
    r.close().unwrap();
    let want = [(START, 3600), (START + 3600, 3600), (START + 7200, 3600)];
    fs::write(dir.0.join("hours/2025-12.rasd"), "").unwrap();
    for _ in 0..3 {
        Recorder::open(dir.store(), START + 3 * 3600 + 120).unwrap().close().unwrap();
        assert_eq!(hours(&dir.store()), want);
    }
}

#[test]
fn a_failure_between_two_files_adds_nothing_twice() {
    let dir = Dir::new("between");
    let store = dir.store();
    let mut r = Recorder::open(store.clone(), START).unwrap();
    // A folder in the way of the next hour's file makes only that one fail.
    let next = dir.0.join("seconds/2025-11-14T22.rasd");
    fs::create_dir_all(&next).unwrap();
    for ts in (START + 3500..START + 3900).step_by(10) {
        let _ = r.push(row(ts, "app"));
    }
    fs::remove_dir(&next).unwrap();
    record(&mut r, START + 3900, START + 3970);
    let rows = store.range(&SECONDS, START, START + 3960).unwrap();
    assert_eq!(rows.len(), 46);
    assert!(rows.iter().all(|r| r.secs == 10));
}

#[test]
fn a_clock_that_was_ahead_costs_nothing_later() {
    let dir = Dir::new("ahead");
    let store = dir.store();
    let future = START + 20 * 365 * 86400;
    let mut r = Recorder::open(store.clone(), future).unwrap();
    record(&mut r, future, future + 26 * 3600);
    // The clock is put right.
    record(&mut r, START, START + 1800);
    r.close().unwrap();
    let r = Recorder::open(store.clone(), START + 7200).unwrap();
    r.close().unwrap();
    assert_eq!(hours(&store)[0], (START, 1800));
    assert_eq!(store.range(&SECONDS, START, START + 1800).unwrap().len(), 180);
}

fn talk(app: &str, host: u8, bytes: u64) -> Talk {
    let peer = Peer { addr: [10, 0, 0, host].into(), port: 443, udp: false, incoming: false };
    Talk { app: app.into(), peer, bytes: [bytes, 0] }
}

#[test]
fn talks_add_up_and_go_after_90_days() {
    let dir = Dir::new("talks");
    let store = dir.store();
    let mut r = Recorder::open(store.clone(), START).unwrap();
    for minute in 0..120 {
        r.push_talks(START + minute * 60, vec![talk("a", 1, 10), talk("b", 2, 1)]).unwrap();
    }
    r.close().unwrap();
    let mut r = Recorder::open(store.clone(), START + 7200).unwrap();
    let check = || {
        let hours = store.talks(START, START + 7200).unwrap();
        assert_eq!(hours.iter().map(|h| h.0).collect::<Vec<_>>(), [START, START + 3600]);
        for mut talks in hours.into_iter().map(|h| h.1) {
            talks.sort_by_key(|t| t.peer);
            assert_eq!(talks.iter().map(|t| &*t.app).collect::<Vec<_>>(), ["a", "b"]);
            assert!(talks[0].bytes[0].abs_diff(600) < 20 && talks[1].bytes[0].abs_diff(60) < 2);
        }
    };
    check();
    // The next day, the finished file is rewritten as one.
    let day = 86400;
    let file = store.files(&TALKS).unwrap().remove(0);
    let before = fs::metadata(&file).unwrap().len();
    r.push_talks(START + day, vec![talk("a", 1, 10)]).unwrap();
    assert!(fs::metadata(&file).unwrap().len() * 3 < before);
    check();
    // Days without any talks count as well.
    r.push_talks(START + 90 * day, Vec::new()).unwrap();
    assert_eq!(store.files(&TALKS).unwrap().len(), 2);
    r.push_talks(START + 91 * day, Vec::new()).unwrap();
    assert_eq!(store.files(&TALKS).unwrap().len(), 1);
    r.close().unwrap();
    Recorder::open(store.clone(), START + 99 * day).unwrap().close().unwrap();
    assert!(store.files(&TALKS).unwrap().is_empty());
}

#[test]
fn writes_the_waiting_seconds_when_asked() {
    let dir = Dir::new("asked");
    let mut r = Recorder::open(dir.store(), START).unwrap();
    record(&mut r, START, START + 30);
    let store = dir.store();
    let written = || store.range(&SECONDS, START, START + 60).unwrap().len();
    r.answer().unwrap();
    assert_eq!((written(), store.newest_seconds()), (0, None));
    store.ask_for_seconds();
    r.answer().unwrap();
    assert_eq!(written(), 3);
    // Once is enough for one request.
    record(&mut r, START + 30, START + 40);
    r.answer().unwrap();
    assert_eq!(written(), 3);
}
