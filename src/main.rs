use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

// Run a command and give back what it printed.
fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("could not run the command");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

// Give back everything connected right now, as one of:
//   "chrome.exe 443"                    this PC reached out
//   "System IN 445 from 192.168.1.20"   something reached in
fn snapshot() -> BTreeSet<String> {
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

    // Ports this PC answers on
    let mut listening = HashSet::new();
    for line in net.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if let ["TCP", local, _remote, "LISTENING", _pid] = cols[..]
            && let Some((_ip, port)) = local.rsplit_once(':')
        {
            listening.insert(port);
        }
    }

    let mut now = BTreeSet::new();
    for line in net.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if let ["TCP", local, remote, "ESTABLISHED", pid] = cols[..] {
            // Skip this PC talking to itself
            if remote.starts_with("127.") || remote.starts_with("[::1]") {
                continue;
            }
            // Split both "address:port" pairs, or skip the line
            let Some((_, my_port)) = local.rsplit_once(':') else {
                continue;
            };
            let Some((their_ip, their_port)) = remote.rsplit_once(':') else {
                continue;
            };

            let name = names.get(pid).copied().unwrap_or("unknown");
            if listening.contains(my_port) {
                now.insert(format!("{name} IN {my_port} from {their_ip}"));
            } else {
                now.insert(format!("{name} {their_port}"));
            }
        }
    }
    now
}

fn main() {
    // What we already said is normal (empty if there's no file yet)
    let saved = fs::read_to_string("baseline.txt").unwrap_or_default();
    let mut known: BTreeSet<String> = saved.lines().map(String::from).collect();

    // The word after "cargo run --", if there is one
    let mode = std::env::args().nth(1).unwrap_or_default();

    match mode.as_str() {
        "learn" => {
            known.extend(snapshot());
            let list: Vec<String> = known.into_iter().collect();
            fs::write("baseline.txt", list.join("\n")).expect("could not save");
            println!("Saved {} entries as normal.", list.len());
        }
        "watch" => {
            println!("Watching. Press Ctrl+C to stop.");
            loop {
                for item in snapshot() {
                    // insert() is true only the first time it sees an item
                    if known.insert(item.clone()) {
                        println!("NEW  {item}");
                    }
                }
                sleep(Duration::from_secs(2));
            }
        }
        _ => {
            for item in snapshot().difference(&known) {
                println!("NEW  {item}");
            }
            println!("Check finished.");
        }
    }
}