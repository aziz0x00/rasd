pub mod agent;
pub mod app;
pub mod audit;
pub mod codec;
pub mod container;
pub mod decide;
pub mod disks;
pub mod evidence;
pub mod forecast;
pub mod gpu;
pub mod guard;
pub mod kernel;
pub mod machine;
pub mod memory;
pub mod net;
pub mod procfs;
pub mod row;
pub mod sample;
pub mod sensors;
pub mod setup;
pub mod sources;
pub mod store;
pub mod tell;
pub mod time;
pub mod ui;
pub mod units;
pub mod verdict;
pub mod vet;
pub mod ways;

pub fn say(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{text}");
}
