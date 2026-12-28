use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::process::Command;

// Run a command and give back what it printed.
fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("could not run the command");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn main() {
    let tasks = run("tasklist", &["/fo", "csv", "/nh"]);
    let net = run("netstat", &["-ano"]);

    // Process ID -> program name
    let mut names = HashMap::new();
    for line in tasks.lines() {
        let mut cols = line.trim_matches('"').split("\",\"");
        if let (Some(name), Some(pid)) = (cols.next(), cols.next()) {
            names.insert(pid, name);
        }
    }

    // "program port" for everything connected right now
    let mut now = BTreeSet::new();
    for line in net.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if let ["TCP", _local, remote, "ESTABLISHED", pid] = cols[..] {
            // Skip this PC talking to itself
            if remote.starts_with("127.") || remote.starts_with("[::1]") {
                continue;
            }
            let name = names.get(pid).copied().unwrap_or("unknown");
            if let Some((_ip, port)) = remote.rsplit_once(':') {
                now.insert(format!("{name} {port}"));
            }
        }
    }

    // What we already said is normal (empty if there's no file yet)
    let saved = fs::read_to_string("baseline.txt").unwrap_or_default();
    let mut known: BTreeSet<String> = saved.lines().map(String::from).collect();

    if std::env::args().any(|arg| arg == "learn") {
        known.extend(now);
        let list: Vec<String> = known.into_iter().collect();
        fs::write("baseline.txt", list.join("\n")).expect("could not save");
        println!("Saved {} entries as normal.", list.len());
    } else {
        for item in now.difference(&known) {
            println!("NEW  {item}");
        }
        println!("Check finished.");
    }
}