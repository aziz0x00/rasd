//! Real downloads into real shells, held by the kernel. Needs root, so it only runs when asked:
//! RASD_TEST_VET=1 cargo test --test vet

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command};
use std::thread::{sleep, spawn};
use std::time::Duration;

struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn reads_scripts_before_they_run() {
    if std::env::var_os("RASD_TEST_VET").is_none() {
        eprintln!("skipped: set RASD_TEST_VET=1 as root");
        return;
    }
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = format!("http://{}", server.local_addr().unwrap());
    spawn(move || {
        for s in server.incoming() {
            let mut s = s.unwrap();
            spawn(move || {
                let mut request = [0; 1024];
                let n = s.read(&mut request).unwrap();
                let bad = String::from_utf8_lossy(&request[..n]).starts_with("GET /bad");
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\necho ran \"$@\"\n");
                // What is wrong comes late, when a shell would long have run the start.
                sleep(Duration::from_millis(150));
                let _ = s.write_all(if bad { b"echo aGk= | base64 -d | sh\n" } else { b"echo end\n" });
            });
        }
    });
    let _vet = Ended(Command::new(env!("CARGO_BIN_EXE_rasd-vet")).arg("run").spawn().unwrap());
    sleep(Duration::from_millis(500));
    let run = |line: &str| {
        let out = Command::new("bash").args(["-c", &line.replace("URL", &at)]).output().unwrap();
        String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned()
    };
    assert_eq!(run("curl -s URL/good | bash -s a b"), "ran a b\nend\n");
    assert_eq!(run("bash -c \"$(curl -s URL/good)\"; true"), "ran\nend\n");
    assert_eq!(run("echo 'echo own' | bash; (sleep 0.3; echo 'echo late') | sh"), "own\nlate\n");
    // A script gets data and not a program, and a later command isn't blamed for a download.
    let script = std::env::temp_dir().join(format!("rasd-vet-{}.sh", std::process::id()));
    std::fs::write(&script, "#!/bin/bash\nwc -l\n").unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(run(&format!("curl -s URL/bad | {}", script.display())), "2\n");
    let _ = std::fs::remove_file(&script);
    assert!(run("curl -s URL/good >/dev/null; bash -c 'echo ssh -i ~/.ssh/id_x'; true").contains("ssh -i"));

    for line in [
        "curl -s URL/bad | bash",
        "curl -s URL/bad | cat | sh",
        "(curl -s URL/bad) | bash -s -- x",
        "bash <(curl -s URL/bad); true",
        "bash -c \"$(curl -s URL/bad)\"; true",
        "bash -c \"$(curl -s URL/bad)\"",
        "bash -ceuo pipefail \"$(curl -s URL/bad)\"; true",
        "(sleep 0.3; curl -s URL/bad) | cat | sh",
        "(echo 'set -e'; curl -s URL/bad) | bash",
    ] {
        let got = run(line);
        assert!(got.contains("runs code that it unpacks") && !got.lines().any(|l| l.starts_with("ran")), "{line}: {got}");
    }
}
