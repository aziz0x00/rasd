//! Reads scripts that a download feeds to a shell, before the shell runs them. Needs root, and
//! keeps running.

use rasd::vet::{DIR, run};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args != ["run"] {
        println!("Usage: rasd-vet run   Read what curl or wget feeds to a shell, before it runs. Needs root");
        return;
    }
    if let Err(e) = run(Path::new(DIR)) {
        eprintln!("rasd-vet: {e}");
        std::process::exit(1);
    }
}
