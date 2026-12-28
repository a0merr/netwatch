// The --release version runs with no window. "cargo run" still prints as usual.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::Local;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;
use std::{env, fs};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

const NORMAL: &str = "baseline.txt"; // things you said are fine
const PENDING: &str = "pending.txt"; // things waiting for you to decide
const NO_WINDOW: u32 = 0x0800_0000; // Windows' code for "don't open a window"

// Run a command and give back what it printed.
fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .creation_flags(NO_WINDOW)
        .output()
        .expect("could not run the command");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

// Read a saved list (empty if there's no file yet).
fn load(path: &str) -> BTreeSet<String> {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines().map(String::from).collect()
}

// Save a list, one item per line.
fn save(path: &str, items: &BTreeSet<String>) {
    let list: Vec<&str> = items.iter().map(String::as_str).collect();
    fs::write(path, list.join("\n")).expect("could not save");
}

// Send one status update to Agent HQ.
fn tell_hq(status: &str, message: &str) {
    let (Ok(url), Ok(token)) = (env::var("HQ_URL"), env::var("HQ_TOKEN")) else {
        println!("(Agent HQ: HQ_URL or HQ_TOKEN isn't set)");
        return;
    };
    // Use the encryption and trusted certificates built into Windows
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .tls_config(tls)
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

// Give back everything connected right now (see parse for the shape).
fn snapshot() -> BTreeMap<String, String> {
    let list_programs = || run("tasklist", &["/svc", "/fo", "csv", "/nh"]);
    let mut tasks = list_programs();
    let net = run("netstat", &["-ano"]);

    // A program can start between those two commands. If one has no name, look again.
    if parse(&tasks, &net)
        .keys()
        .any(|k| k.starts_with("unknown "))
    {
        tasks += &list_programs();
    }
    parse(&tasks, &net)
}

// Read the text from tasklist and netstat, as short name -> full line:
//   "chrome.exe 443" -> "chrome.exe 443 to 142.250.72.14"
//   "svchost.exe (BITS) 80" -> "svchost.exe (BITS) 80 to 142.250.72.14"
//   "System IN 445 from 192.168.1.20" -> the same text
fn parse(tasks: &str, net: &str) -> BTreeMap<String, String> {
    // Process ID -> program name
    let mut names = HashMap::new();
    for line in tasks.lines() {
        let cols: Vec<&str> = line.trim_matches('"').split("\",\"").collect();
        if let [name, pid, services] = cols[..] {
            // Many Windows services share the name svchost.exe, so add which one.
            // One with no service is worth a look: malware likes to borrow the name.
            let name = match (name, services) {
                ("svchost.exe", "N/A") => "svchost.exe (no service)".to_string(),
                ("svchost.exe", _) => {
                    let list: Vec<&str> = services.split(',').map(base_name).collect();
                    format!("svchost.exe ({})", list.join(","))
                }
                _ => name.to_string(),
            };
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

            let name = names.get(pid).map_or("unknown", String::as_str);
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

// Some services get a new code at every sign-in: "CDPUserSvc_5a3b2" -> "CDPUserSvc".
fn base_name(service: &str) -> &str {
    match service.rsplit_once('_') {
        Some((base, code)) if code.chars().all(|c| c.is_ascii_hexdigit()) => base,
        _ => service,
    }
}

// Turn a full line back into its short name, the part we compare.
fn short_name(line: &str) -> &str {
    line.rsplit_once(" to ").map_or(line, |(short, _)| short)
}

fn main() {
    let mut known = load(NORMAL);

    // The words after "cargo run --", if there are any
    let mode = env::args().nth(1).unwrap_or_default();
    let word = env::args().nth(2).unwrap_or_default().to_lowercase();

    match mode.as_str() {
        "learn" => {
            known.extend(snapshot().into_keys());
            save(NORMAL, &known);
            println!("Saved {} entries as normal.", known.len());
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
                    // The time keeps every alert different, so none are skipped
                    let time = Local::now().format("%-I:%M %p");
                    tell_hq("needs_approval", &format!("{time}: {}", found.join(", ")));
                    let mut pending = load(PENDING);
                    pending.extend(found);
                    save(PENDING, &pending);
                }
                sleep(Duration::from_secs(2));
            }
        }
        "pending" => {
            for line in load(PENDING) {
                println!("{line}");
            }
            println!("End of list.");
        }
        "approve" | "clear" => {
            if word.is_empty() {
                println!("Say which one, like: {mode} onedrive");
                return;
            }
            // Split the list in two: lines that contain the word, and the rest
            let (picked, rest): (BTreeSet<String>, BTreeSet<String>) = load(PENDING)
                .into_iter()
                .partition(|line| line.to_lowercase().contains(&word));
            for line in &picked {
                let short = short_name(line);
                if mode == "approve" {
                    known.insert(short.to_string());
                }
                println!("{mode}: {short}");
            }
            save(NORMAL, &known);
            save(PENDING, &rest);
            println!("{} picked, {} still waiting.", picked.len(), rest.len());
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

#[cfg(test)]
mod tests {
    use super::*;

    // Shaped like the real output, with made-up programs and addresses
    const TASKS: &str = r#"
"System","4","N/A"
"chrome.exe","4321","N/A"
"svchost.exe","1200","BITS"
"svchost.exe","1210","CDPUserSvc_5a3b2,Net_Helper"
"svchost.exe","1220","N/A"
"spoolsv.exe","1300","Spooler"
"#;

    const NET: &str = "
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    192.168.1.5:50111      203.0.113.9:443        ESTABLISHED     4321
  TCP    192.168.1.5:445        192.168.1.20:34006     ESTABLISHED     4
  TCP    [2001:db8::5]:50112    [2001:db8::9]:8443     ESTABLISHED     4321
  TCP    127.0.0.1:50113        127.0.0.1:8000         ESTABLISHED     4321
  TCP    192.168.1.5:50114      203.0.113.9:80         TIME_WAIT       0
  UDP    0.0.0.0:5353           *:*                                    4321
";

    #[test]
    fn outgoing_is_saved_by_port_not_address() {
        let now = parse(TASKS, NET);
        assert_eq!(now["chrome.exe 443"], "chrome.exe 443 to 203.0.113.9");
    }

    #[test]
    fn incoming_shows_our_port_and_who_connected() {
        let now = parse(TASKS, NET);
        assert!(now.contains_key("System IN 445 from 192.168.1.20"));
    }

    #[test]
    fn incoming_ignores_the_other_sides_random_port() {
        let later = NET.replace("34006", "51877");
        assert_eq!(parse(TASKS, NET), parse(TASKS, &later));
    }

    #[test]
    fn ipv6_addresses_work() {
        let now = parse(TASKS, NET);
        assert_eq!(now["chrome.exe 8443"], "chrome.exe 8443 to [2001:db8::9]");
    }

    #[test]
    fn skips_this_pc_closed_connections_and_udp() {
        // Only the three real connections above should be left
        assert_eq!(parse(TASKS, NET).len(), 3);
    }

    #[test]
    fn a_program_we_cannot_name_is_still_reported() {
        let now = parse("", NET);
        assert!(now.contains_key("unknown 443"));
    }

    #[test]
    fn svchost_says_which_service_it_is() {
        let net = "TCP 192.168.1.5:50115 203.0.113.9:80 ESTABLISHED 1200";
        assert!(parse(TASKS, net).contains_key("svchost.exe (BITS) 80"));
    }

    #[test]
    fn the_code_added_at_each_sign_in_is_dropped() {
        let net = "TCP 192.168.1.5:50115 203.0.113.9:443 ESTABLISHED 1210";
        assert!(parse(TASKS, net).contains_key("svchost.exe (CDPUserSvc,Net_Helper) 443"));
    }

    #[test]
    fn svchost_with_no_service_stands_out() {
        let net = "TCP 192.168.1.5:50115 203.0.113.9:443 ESTABLISHED 1220";
        assert!(parse(TASKS, net).contains_key("svchost.exe (no service) 443"));
    }

    #[test]
    fn other_services_keep_their_plain_name() {
        let net = "TCP 192.168.1.5:50116 192.168.1.30:80 ESTABLISHED 1300";
        assert!(parse(TASKS, net).contains_key("spoolsv.exe 80"));
    }

    #[test]
    fn a_second_look_can_name_a_new_program() {
        let net = "TCP 192.168.1.5:50117 203.0.113.9:443 ESTABLISHED 5000";
        assert!(parse(TASKS, net).contains_key("unknown 443"));

        let both = format!("{TASKS}\"curl.exe\",\"5000\",\"N/A\"\r\n");
        assert!(parse(&both, net).contains_key("curl.exe 443"));
    }

    #[test]
    fn approving_a_line_saves_the_name_we_compare() {
        for (short, line) in parse(TASKS, NET) {
            assert_eq!(short_name(&line), short);
        }
    }
}
