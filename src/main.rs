// The --release version runs with no window. "cargo run" still prints as usual.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::Local;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Error, ErrorKind, Result};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};
use std::{env, fs, process};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

const NORMAL: &str = "baseline.txt"; // things you said are fine
const PENDING: &str = "pending.txt"; // things waiting for you to decide
const NO_WINDOW: u32 = 0x0800_0000; // Windows' code for "don't open a window"

const CHECK_EVERY: Duration = Duration::from_secs(2);
const REPORT_EVERY: Duration = Duration::from_secs(10 * 60); // "still alive", even when it's quiet
const RETRY_AFTER: Duration = Duration::from_secs(60); // when Agent HQ didn't get the last report
const TOO_MANY_FAILS: u32 = 5; // failed checks in a row before Agent HQ hears about it

// Run a command and give back what it printed.
fn run(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|problem| Error::other(format!("{program}: {problem}")))?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    if text.trim().is_empty() {
        return Err(Error::other(format!("{program} printed nothing")));
    }
    Ok(text)
}

// Read a saved list. No file yet means an empty list, but a file we can't read is a problem:
// treating it as empty would make everything look new.
fn load(path: &str) -> Result<BTreeSet<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text.lines().map(String::from).collect()),
        Err(problem) if problem.kind() == ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(problem) => Err(Error::other(format!("{path}: {problem}"))),
    }
}

// Save a list, one item per line. It's written to a second file that then takes the first
// one's place, so a running watch never reads a half-written list.
fn save(path: &str, items: &BTreeSet<String>) -> Result<()> {
    let list: Vec<&str> = items.iter().map(String::as_str).collect();
    let temp = format!("{path}.{}.tmp", process::id());
    fs::write(&temp, list.join("\n"))
        .and_then(|()| fs::rename(&temp, path))
        .map_err(|problem| Error::other(format!("{path}: {problem}")))
}

// Is Agent HQ set up on this PC? If so, give back its address and token.
fn hq() -> Option<(String, String)> {
    Some((env::var("HQ_URL").ok()?, env::var("HQ_TOKEN").ok()?))
}

// Send one status update to Agent HQ. Gives back false if it needs sending again.
fn tell_hq(status: &str, message: &str) -> bool {
    let Some((url, token)) = hq() else {
        return true; // nowhere to send it, so nothing to retry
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
    // Say when the next report is due. If it doesn't come, Agent HQ knows netwatch stopped.
    let next_run = Local::now().timestamp_millis() + REPORT_EVERY.as_millis() as i64;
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
            "next_run": next_run,
            "schedule": "Every 10 minutes",
        }));
    if let Err(problem) = &result {
        println!("(Agent HQ: {problem})");
    }
    result.is_ok()
}

// Give back everything connected right now (see parse for the shape).
fn snapshot() -> Result<BTreeMap<String, String>> {
    let list_programs = || run("tasklist", &["/svc", "/fo", "csv", "/nh"]);
    let mut tasks = list_programs()?;
    let net = run("netstat", &["-ano"])?;

    // Windows always has a few ports open. If we can't see any, we can't see connections either.
    if !net.contains("LISTENING") {
        return Err(Error::other("can't read netstat (is Windows in English?)"));
    }

    // A program can start between those two commands. If one has no name, look again.
    if parse(&tasks, &net)
        .keys()
        .any(|k| k.starts_with("unknown "))
    {
        tasks += &list_programs()?;
    }
    Ok(parse(&tasks, &net))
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

// Pick out what deserves an alert: it just connected, and it isn't normal or already waiting.
// "before" is what was connected at the last check. Without it, something you cleared would
// come straight back while it's still connected.
fn new_items(
    now: &BTreeMap<String, String>,
    before: &BTreeSet<String>,
    known: &BTreeSet<String>,
    waiting: &BTreeSet<String>,
) -> Vec<String> {
    let waiting: HashSet<&str> = waiting.iter().map(|line| short_name(line)).collect();
    now.iter()
        .filter(|(short, _)| !before.contains(*short))
        .filter(|(short, _)| !known.contains(*short) && !waiting.contains(short.as_str()))
        .map(|(_, line)| line.clone())
        .collect()
}

// What Agent HQ should show right now: a status and a message.
fn report(problem: Option<&str>, alerts: &[String], waiting: usize) -> (&'static str, String) {
    if let Some(problem) = problem {
        ("error", format!("Can't check connections: {problem}"))
    } else if waiting == 0 {
        ("idle", "Watching for new connections".to_string())
    } else if alerts.is_empty() {
        // Left over from before netwatch started
        ("needs_approval", format!("{waiting} still waiting for you"))
    } else {
        ("needs_approval", alerts.join("; "))
    }
}

// What the watch remembers from one check to the next.
#[derive(Default)]
struct Watcher {
    before: BTreeSet<String>,  // what was connected at the last check
    unsaved: BTreeSet<String>, // new items that aren't in pending.txt yet
    alerts: Vec<String>,       // the latest alerts, for Agent HQ
    delivered: bool,           // Agent HQ has those alerts
    waiting: usize,            // how many items are waiting for you
}

impl Watcher {
    // Look once. If something goes wrong, nothing found is lost: the next check carries on.
    fn check(&mut self) -> Result<()> {
        let now = snapshot()?;
        // Read the lists every time, so approve and clear work while this runs. The waiting list
        // goes first, because approve adds to the normal list before it takes items off this one.
        let mut waiting = load(PENDING)?;
        let known = load(NORMAL)?;
        waiting.extend(self.unsaved.iter().cloned());

        let found = new_items(&now, &self.before, &known, &waiting);
        self.before = now.into_keys().collect();

        // Keep adding to the alert until Agent HQ has it, then start a fresh one
        if waiting.is_empty() || (self.delivered && !found.is_empty()) {
            self.alerts.clear();
            self.delivered = false;
        }
        if !found.is_empty() {
            for line in &found {
                println!("NEW  {line}");
            }
            // The time keeps every alert different, so none are skipped
            let time = Local::now().format("%-I:%M %p");
            self.alerts.push(format!("{time}: {}", found.join(", ")));
            self.unsaved.extend(found.iter().cloned());
            waiting.extend(found);
        }

        self.waiting = waiting.len();
        if !self.unsaved.is_empty() {
            save(PENDING, &waiting)?;
            self.unsaved.clear();
        }
        Ok(())
    }
}

// Keep checking until you stop it. A problem skips one check, but never ends the watch.
fn watch() {
    println!("Watching. Press Ctrl+C to stop.");
    if hq().is_none() {
        println!("(Agent HQ: HQ_URL or HQ_TOKEN isn't set)");
    }

    let mut watcher = Watcher::default();
    let mut fails = 0; // failed checks in a row
    let mut problem = None;
    let mut current = ("", String::new()); // the report Agent HQ should have
    let mut due = Instant::now(); // when to send it

    loop {
        match watcher.check() {
            Ok(()) => {
                fails = 0;
                problem = None;
            }
            Err(error) => {
                println!("(Skipped a check: {error})");
                fails += 1;
                if fails >= TOO_MANY_FAILS {
                    problem = Some(error.to_string());
                }
            }
        }

        let latest = report(problem.as_deref(), &watcher.alerts, watcher.waiting);
        if latest != current {
            current = latest;
            due = Instant::now();
        }
        // Repeating the same report is safe: Agent HQ stays quiet, even after Mark seen
        if Instant::now() >= due {
            let (status, message) = &current;
            let sent = tell_hq(status, message);
            if sent && *status == "needs_approval" {
                watcher.delivered = true;
            }
            due = Instant::now() + if sent { REPORT_EVERY } else { RETRY_AFTER };
        }
        sleep(CHECK_EVERY);
    }
}

fn main() -> Result<()> {
    // The words after "cargo run --", if there are any
    let mode = env::args().nth(1).unwrap_or_default();
    let word = env::args().nth(2).unwrap_or_default().to_lowercase();

    match mode.as_str() {
        "learn" => {
            let mut known = load(NORMAL)?;
            known.extend(snapshot()?.into_keys());
            save(NORMAL, &known)?;
            println!("Saved {} entries as normal.", known.len());
        }
        "watch" => watch(),
        "pending" => {
            for line in load(PENDING)? {
                println!("{line}");
            }
            println!("End of list.");
        }
        "approve" | "clear" => {
            if word.is_empty() {
                println!("Say which one, like: {mode} onedrive");
                return Ok(());
            }
            // Split the list in two: lines that contain the word, and the rest
            let (picked, rest): (BTreeSet<String>, BTreeSet<String>) = load(PENDING)?
                .into_iter()
                .partition(|line| line.to_lowercase().contains(&word));
            for line in &picked {
                println!("{mode}: {}", short_name(line));
            }
            if mode == "approve" {
                let mut known = load(NORMAL)?;
                known.extend(picked.iter().map(|line| short_name(line).to_string()));
                save(NORMAL, &known)?;
            }
            save(PENDING, &rest)?;
            println!("{} picked, {} still waiting.", picked.len(), rest.len());
        }
        _ => {
            let known = load(NORMAL)?;
            for (short, line) in snapshot()? {
                if !known.contains(&short) {
                    println!("NEW  {line}");
                }
            }
            println!("Check finished.");
        }
    }
    Ok(())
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

    // Make a list out of a few words
    fn list(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn normal_and_waiting_items_are_not_new() {
        let now = parse(TASKS, NET);
        let known = list(&["chrome.exe 443"]);
        // Waiting since an earlier connection to a different address
        let waiting = list(&["chrome.exe 8443 to 198.51.100.7"]);
        let found = new_items(&now, &list(&[]), &known, &waiting);
        assert_eq!(found, ["System IN 445 from 192.168.1.20"]);
    }

    #[test]
    fn a_cleared_item_alerts_again_when_it_reconnects() {
        let now = parse(TASKS, NET);
        let known = list(&["chrome.exe 443", "chrome.exe 8443"]);
        let none = list(&[]);

        // Cleared, but still connected since the last check: stay quiet
        let still_there = now.keys().cloned().collect();
        assert!(new_items(&now, &still_there, &known, &none).is_empty());

        // It went away and came back
        assert_eq!(new_items(&now, &none, &known, &none).len(), 1);
    }

    #[test]
    fn the_report_never_hides_a_waiting_alert() {
        let alerts = ["1:06 PM: curl.exe 443 to 203.0.113.9".to_string()];
        assert_eq!(report(None, &[], 0).0, "idle");
        assert_eq!(report(None, &[], 2).0, "needs_approval");
        assert_eq!(
            report(None, &alerts, 1),
            ("needs_approval", alerts[0].clone())
        );
        assert_eq!(report(Some("netstat"), &alerts, 1).0, "error");
    }

    #[test]
    fn a_saved_list_reads_back_the_same() {
        let path = env::temp_dir().join(format!("netwatch-test-{}.txt", process::id()));
        let path = path.to_str().unwrap();
        assert!(load(path).unwrap().is_empty()); // no file yet

        save(path, &list(&["old"])).unwrap();
        save(path, &list(&["chrome.exe 443", "curl.exe 80"])).unwrap(); // replaces it
        assert_eq!(
            load(path).unwrap(),
            list(&["chrome.exe 443", "curl.exe 80"])
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_list_we_cannot_read_is_a_problem_not_an_empty_list() {
        // A folder can't be read as a file
        assert!(load("src").is_err());
    }
}
