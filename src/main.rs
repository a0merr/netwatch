use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;
use std::{env, fs};

// Run a command and give back what it printed.
fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("could not run the command");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

// Send one status update to Agent HQ.
fn tell_hq(status: &str, message: &str) {
    let (Ok(url), Ok(token)) = (env::var("HQ_URL"), env::var("HQ_TOKEN")) else {
        println!("(Agent HQ: HQ_URL or HQ_TOKEN isn't set)");
        return;
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .build()
        .into();
    let result = agent
        .post(format!("{}/api/checkin", url.trim_end_matches('/')))
        .header("Authorization", format!("Bearer {token}"))
        .header("User-Agent", "netwatch/0.1")
        .send_json(json!({
            "name": "Netwatch",
            "group": "Ops",
            "system": "Rust",
            "status": status,
            "message": message,
            "hold": true,
        }));
    if let Err(problem) = result {
        println!("(Agent HQ: {problem})");
    }
}

// Give back everything connected right now, as short name -> full line:
//   "chrome.exe 443" -> "chrome.exe 443 to 142.250.72.14"
//   "System IN 445 from 192.168.1.20" -> the same text
fn snapshot() -> BTreeMap<String, String> {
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

    let mut now = BTreeMap::new();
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
                let line = format!("{name} IN {my_port} from {their_ip}");
                now.insert(line.clone(), line);
            } else {
                let short = format!("{name} {their_port}");
                let line = format!("{short} to {their_ip}");
                now.insert(short, line);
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
    let mode = env::args().nth(1).unwrap_or_default();

    match mode.as_str() {
        "learn" => {
            known.extend(snapshot().into_keys());
            let list: Vec<String> = known.into_iter().collect();
            fs::write("baseline.txt", list.join("\n")).expect("could not save");
            println!("Saved {} entries as normal.", list.len());
        }
        "watch" => {
            println!("Watching. Press Ctrl+C to stop.");
            tell_hq("idle", "Watching for new connections");
            loop {
                let mut found = Vec::new();
                for (short, line) in snapshot() {
                    // insert() is true only the first time it sees an item
                    if known.insert(short) {
                        println!("NEW  {line}");
                        found.push(line);
                    }
                }
                if !found.is_empty() {
                    tell_hq("needs_approval", &format!("New: {}", found.join(", ")));
                }
                sleep(Duration::from_secs(2));
            }
        }
        _ => {
            for (short, line) in snapshot() {
                if !known.contains(&short) {
                    println!("NEW  {line}");
                }
            }
            println!("Check finished.");
        }
    }
}