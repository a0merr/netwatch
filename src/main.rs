// The --release version runs with no window. "cargo run" still prints as usual.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::Local;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Error, ErrorKind, Result, Write, stdin, stdout};
use std::thread::sleep;
use std::time::{Duration, Instant};
use std::{env, fs, process};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

// Each system has its own way to list connections. Only the one you're building for is used.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{ALWAYS_ON, DESK, Programs, snapshot};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::{ALWAYS_ON, DESK, Signers as Programs, snapshot};

const NORMAL: &str = "baseline.txt"; // things you said are fine
const PENDING: &str = "pending.txt"; // things waiting for you to decide

const CHECK_EVERY: Duration = Duration::from_secs(2);
const REPORT_EVERY: Duration = Duration::from_secs(10 * 60); // "still alive", even when it's quiet
const RETRY_AFTER: Duration = Duration::from_secs(60); // when Agent HQ didn't get the last report
const TOO_MANY_FAILS: u32 = 5; // failed checks in a row before Agent HQ hears about it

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
    // Use the encryption and trusted certificates that came with this PC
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
    // A laptop can't promise that: closing the lid would look the same. Then this is None.
    let next_run =
        ALWAYS_ON.then(|| Local::now().timestamp_millis() + REPORT_EVERY.as_millis() as i64);
    let result = agent
        .post(format!("{}/api/checkin", url.trim_end_matches('/')))
        .header("Authorization", format!("Bearer {token}"))
        .header(
            "User-Agent",
            concat!("netwatch/", env!("CARGO_PKG_VERSION")),
        )
        .send_json(json!({
            "name": DESK,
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

// Write one connection as (short name, full line). An incoming one goes by our port and who
// connected, because the other side's port is random.
fn describe_connection(
    name: &str,
    incoming: bool,
    my_port: &str,
    their_ip: &str,
    their_port: &str,
) -> (String, String) {
    if incoming {
        let line = format!("{name} IN {my_port} from {their_ip}");
        (line.clone(), line)
    } else {
        let short = format!("{name} {their_port}");
        let line = format!("{short} to {their_ip}");
        (short, line)
    }
}

// Turn a full line back into its short name, the part we compare. An address has no spaces,
// so a folder called "how to" isn't mistaken for one.
fn short_name(line: &str) -> &str {
    match line.rsplit_once(" to ") {
        Some((short, address)) if !address.contains(' ') => short,
        _ => line,
    }
}

// Which script is this Python running? "words" is the command that started it, after "python":
//   -u backup.py --fast  -> "backup.py"
//   start.py backup.py   -> "start.py > backup.py"
//   -m ulauncher start   -> "-m ulauncher"
//   -c "print(1)"        -> "-c"
// The rest of the command stays out of our lists, because it can hold passwords.
// "full" turns the script's name into what we save: Linux can add the folder it's in.
fn python_script<'a>(
    words: impl IntoIterator<Item = &'a str>,
    full: impl Fn(&str) -> String,
) -> String {
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        if word == "--check-hash-based-pycs" {
            words.next(); // the one long option with a value after it
            continue;
        }
        let Some(letters) = word.strip_prefix('-') else {
            // Not an option, so it's the script. If it was given another script, that's probably
            // the one doing the work, so name both.
            let is_script = |word: &&str| !word.starts_with('-') && word.ends_with(".py");
            return match words.find(is_script) {
                Some(other) => format!("{} > {}", full(word), full(other)),
                None => full(word),
            };
        };
        // Options can share a dash: "-um backup" means "-u -m backup". These four take a value,
        // either right after the letter or as the next word.
        if let Some(at) = letters.find(['c', 'm', 'W', 'X']) {
            let (option, value) = letters[at..].split_at(1);
            let value = if value.is_empty() {
                words.next().unwrap_or_default()
            } else {
                value
            };
            match option {
                "c" => return "-c".to_string(),
                "m" => return format!("-m {value}"),
                _ => {} // -W and -X are settings, so keep looking
            }
        }
    }
    "no script".to_string()
}

// Did netwatch fail to find out which program or script this is? Trusting one of these would trust
// every one it can't name on that port. "unknown [/opt/unknown] 443" is fine: that one has a file.
fn is_unknown(line: &str) -> bool {
    let name = line.split(" [").next().unwrap_or(line); // the part before the signer or file
    name.ends_with(" (unknown script)")
        || line.strip_prefix("unknown ").is_some_and(|rest| {
            !rest.starts_with('[') || rest.starts_with("[gone]") || rest.starts_with("[hidden]")
        })
}

// The lines that contain the whole phrase. Capitals don't matter.
fn matching(list: &BTreeSet<String>, phrase: &str) -> BTreeSet<String> {
    let phrase = phrase.to_lowercase();
    list.iter()
        .filter(|line| line.to_lowercase().contains(&phrase))
        .cloned()
        .collect()
}

// Ask a yes or no question. Anything but yes is a no, and so is having nobody there to answer.
fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N] ");
    stdout().flush()?; // show the question before waiting for the answer
    let mut answer = String::new();
    stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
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
    programs: Programs,        // the programs seen so far
}

impl Watcher {
    // Look once. If something goes wrong, nothing found is lost: the next check carries on.
    fn check(&mut self) -> Result<()> {
        let now = snapshot(&mut self.programs)?;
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
    let phrase = env::args().skip(2).collect::<Vec<_>>().join(" ");

    match mode.as_str() {
        "learn" => {
            let mut known = load(NORMAL)?;
            for (short, line) in snapshot(&mut Programs::default())? {
                if is_unknown(&short) {
                    println!("Not saved, because netwatch can't tell what it is: {line}");
                } else {
                    known.insert(short);
                }
            }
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
            if phrase.trim().is_empty() {
                println!("Say which one, like: {mode} onedrive");
                return Ok(());
            }
            let mut picked = matching(&load(PENDING)?, &phrase);
            if mode == "approve" {
                for line in picked.iter().filter(|line| is_unknown(line)) {
                    println!("Can't approve, because netwatch can't tell what it is: {line}");
                }
                picked.retain(|line| !is_unknown(line));
            }
            for line in &picked {
                println!("{mode}: {}", short_name(line));
            }
            if picked.len() > 1 && !confirm(&format!("{mode} all {}?", picked.len()))? {
                println!("Nothing changed.");
                return Ok(());
            }
            if mode == "approve" {
                let mut known = load(NORMAL)?;
                known.extend(picked.iter().map(|line| short_name(line).to_string()));
                save(NORMAL, &known)?;
            }
            // Read the list again: watch may have added to it while you were deciding
            let mut rest = load(PENDING)?;
            rest.retain(|line| !picked.contains(line));
            save(PENDING, &rest)?;
            println!("{} picked, {} still waiting.", picked.len(), rest.len());
        }
        _ => {
            let known = load(NORMAL)?;
            for (short, line) in snapshot(&mut Programs::default())? {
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

    // What a snapshot looks like, with made-up programs and addresses
    fn sample() -> BTreeMap<String, String> {
        BTreeMap::from([
            describe_connection("chrome.exe", false, "50111", "203.0.113.9", "443"),
            describe_connection("chrome.exe", false, "50112", "[2001:db8::9]", "8443"),
            describe_connection("System", true, "445", "192.168.1.20", "34006"),
        ])
    }

    #[test]
    fn approving_a_line_saves_the_name_we_compare() {
        for (short, line) in sample() {
            assert_eq!(short_name(&line), short);
        }
    }

    // Make a list out of a few words
    fn list(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn the_whole_phrase_has_to_match() {
        let mine = "python3.14 (/home/me/backup.py) [/usr/bin/python3.14] 443 to 203.0.113.9";
        let other = "python3.14 (/tmp/evil.py) [/usr/bin/python3.14] 443 to 203.0.113.9";
        let waiting = list(&[mine, other]);
        assert_eq!(matching(&waiting, "python3.14 (/HOME/me"), list(&[mine]));
        assert_eq!(matching(&waiting, "python3.14 backup.py"), list(&[]));
        assert_eq!(matching(&waiting, "python3.14").len(), 2);
    }

    #[test]
    fn a_program_we_cannot_name_is_never_trusted() {
        assert!(is_unknown("unknown [gone] 443 to 203.0.113.9"));
        assert!(is_unknown("unknown [hidden] IN 22 from 192.168.1.20"));
        assert!(is_unknown("unknown 443")); // Windows can leave out the [ ]
        assert!(!is_unknown("unknown [/opt/unknown] 443")); // a program with that name
        assert!(!is_unknown("svchost.exe (BITS) [hidden] 80"));
        // Python, but the system wouldn't say which script
        assert!(is_unknown("python.exe (unknown script) [Python] 443"));
        assert!(is_unknown(
            "python3.14 (unknown script) [/usr/bin/python3.14] 443"
        ));
        assert!(!is_unknown("python.exe (backup.py) [Python] 443"));
        assert!(!is_unknown(
            r"a.exe [NotSigned: c:\b (unknown script) [1]\a.exe] 443"
        )); // a folder
    }

    #[test]
    fn normal_and_waiting_items_are_not_new() {
        let now = sample();
        let known = list(&["chrome.exe 443"]);
        // Waiting since an earlier connection to a different address
        let waiting = list(&["chrome.exe 8443 to 198.51.100.7"]);
        let found = new_items(&now, &list(&[]), &known, &waiting);
        assert_eq!(found, ["System IN 445 from 192.168.1.20"]);
    }

    #[test]
    fn a_cleared_item_alerts_again_when_it_reconnects() {
        let now = sample();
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

    #[test]
    fn a_folder_name_is_not_mistaken_for_an_address() {
        let line = r"a.exe [NotSigned: c:\how to win\a.exe] IN 445 from 192.168.1.20";
        assert_eq!(short_name(line), line);
        let line = r"a.exe [NotSigned: c:\how to win\a.exe] 443 to 203.0.113.9";
        assert_eq!(
            short_name(line),
            r"a.exe [NotSigned: c:\how to win\a.exe] 443"
        );
    }
}
