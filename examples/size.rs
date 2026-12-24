//! Estimates how much space the history takes, on made-up data that is deliberately noisy:
//! a computer that is never off, with 60 apps always open. Run with `--release`.

use rasd::codec;
use rasd::row::*;

/// A small generator, so that every run gives the same answer.
struct Random(u64);

impl Random {
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Bell-shaped, around zero.
    fn normal(&mut self) -> f64 {
        (0..12).map(|_| self.next()).sum::<f64>() - 6.0
    }
}

/// Bytes for one finished file of `rows` rows.
fn file(rows: i64, step: i64, top: usize) -> usize {
    let mut r = Random(0x9e37_79b9_7f4a_7c15);
    // Each app has its own usual level of everything, and drifts around it.
    let mut apps: Vec<(App, [f64; 4])> = (0..150)
        .map(|i| (format!("some-app-{i}").into(), [3.0, 11.0, 6.0, 8.0].map(|m| m + 1.5 * r.normal())))
        .collect();
    let rows: Vec<Row> = (0..rows)
        .map(|i| {
            let ts = 1_763_154_000 + i * step;
            // Now and then an app is closed and another opened.
            if r.next() < 0.1 {
                let (a, b) = ((r.next() * 60.0) as usize, 60 + (r.next() * 90.0) as usize);
                apps.swap(a, b);
            }
            let mut sys = [0; SYS_COLS];
            let used: Vec<(App, [u64; APP_COLS])> = apps[..60]
                .iter_mut()
                .map(|(app, level)| {
                    level[1] += 0.02 * r.normal();
                    let mut v = |i: usize, spread: f64| (level[i] + spread * r.normal()).exp() as u64;
                    let (cpu, mem) = (v(0, 1.0), v(1, 0.03));
                    let cols = [cpu, cpu * 3 + v(0, 1.0), mem, mem + mem / 16, v(2, 2.0), v(3, 2.0)];
                    (0..APP_COLS).for_each(|c| sys[c] += cols[c]);
                    (app.clone(), cols)
                })
                .collect();
            for c in [NET_RX, NET_TX, NET_RX_PEAK, NET_TX_PEAK, CPU_UNKNOWN] {
                sys[c] = (9.0 + 2.0 * r.normal()).exp() as u64;
            }
            (sys[CPUS], sys[MEM_TOTAL]) = (16, 32 << 20);
            let peak_app = Some(used[(r.next() * 60.0) as usize].0.clone());
            let peak_ts = ts + (r.next() * step as f64) as i64;
            let mut row = Row { ts, secs: step as u32, sys, peak_ts, peak_app, apps: used };
            row.keep_top(top);
            row
        })
        .collect();
    codec::encode(&rows, 19).expect("encoding failed").len()
}

fn main() {
    let mb = |bytes: usize| bytes as f64 / 1e6;
    std::thread::scope(|s| {
        let seconds = s.spawn(|| file(3600, 1, 10) * 25);
        let minutes = s.spawn(|| file(1440, 60, 20) * 32);
        let hours = s.spawn(|| file(730, 3600, 40));
        let [seconds, minutes, month] = [seconds, minutes, hours].map(|t| t.join().unwrap());
        println!("a day of seconds     {:6.1} MB", mb(seconds));
        println!("a month of minutes   {:6.1} MB", mb(minutes));
        println!("20 years of hours    {:6.1} MB", mb(month * 240));
        println!("everything           {:6.1} MB", mb(seconds + minutes + month * 240));
    });
}
