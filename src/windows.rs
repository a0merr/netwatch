// The Windows half of netwatch: who is connected right now, and who signed each program?

use crate::describe_connection;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io::{Error, Result};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::SystemTime;

pub const DESK: &str = "Netwatch"; // our name in Agent HQ
pub const ALWAYS_ON: bool = true; // a desktop PC, so a missing report means something is wrong

const NO_WINDOW: u32 = 0x0800_0000; // Windows' code for "don't open a window"
const ASK_NAME: u32 = 0x1000; // Windows' code for "I only want to ask which program this is"
const ACCESS_DENIED: i32 = 5; // Windows' error when it won't tell you

// PowerShell that checks who signed each file. It gets the files from an environment
// variable, so nothing in a file's name can run as a command. "|" can't be in a file name.
const CHECK_SIGNATURES: &str = r"
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
foreach ($file in $env:NETWATCH_FILES -split '\|') {
    $s = $null
    $signer = ''
    $s = Get-AuthenticodeSignature -LiteralPath $file
    if ($s.SignerCertificate) { $signer = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
    [string]$s.Status + '|' + ($signer -replace '[\r\n]', ' ')
}";

// Three functions that Windows itself provides. Rust can't check code outside Rust,
// so using them takes the word "unsafe".
#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        text: *mut u16,
        length: *mut u32,
    ) -> i32;
    fn CloseHandle(process: *mut c_void) -> i32;
}

// Run a command and give back what it printed.
fn run(command: &mut Command) -> Result<String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|problem| Error::other(format!("{program}: {problem}")))?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    if text.trim().is_empty() {
        return Err(Error::other(format!("{program} printed nothing")));
    }
    Ok(text)
}

// Ask Windows which file a running program came from.
fn program_file(pid: u32) -> Result<String> {
    let mut text = vec![0u16; 32_768]; // room for the longest path Windows allows
    let mut length = text.len() as u32;
    // Safe because: we check that we got the process before using it, "length" tells Windows
    // how much room there is, and we close the process once, when we're done with it.
    unsafe {
        let process = OpenProcess(ASK_NAME, 0, pid);
        if process.is_null() {
            return Err(Error::last_os_error());
        }
        let found = QueryFullProcessImageNameW(process, 0, text.as_mut_ptr(), &mut length);
        let problem = Error::last_os_error();
        CloseHandle(process);
        if found == 0 {
            return Err(problem);
        }
    }
    Ok(String::from_utf16_lossy(&text[..length as usize]))
}

// Turn PowerShell's answer about a file into the part shown in [ ].
//   "Valid|Google LLC" -> "Google LLC"
//   "NotSigned|"       -> "NotSigned: c:\temp\chrome.exe"
fn describe(answer: &str, path: &str) -> String {
    let (status, signer) = answer.trim_end().split_once('|').unwrap_or_default();
    match (status, signer) {
        ("Valid", signer) if !signer.is_empty() => signer.to_string(),
        ("", _) => format!("NotChecked: {}", path.to_lowercase()),
        _ => format!("{status}: {}", path.to_lowercase()),
    }
}

// When a file last changed, and its size
type Stamp = Option<(SystemTime, u64)>;

fn stamp(path: &str) -> Stamp {
    let file = fs::metadata(path).ok()?;
    Some((file.modified().ok()?, file.len()))
}

// Who signed each program. Checking takes a second or so, which is too slow to repeat every
// time, so answers are kept until the file changes.
#[derive(Default)]
pub struct Signers {
    checked: HashMap<String, (Stamp, String)>, // path -> the file as it was, and the answer
}

impl Signers {
    // Check any of these files we haven't seen, or that changed since.
    fn check(&mut self, paths: &BTreeSet<String>) -> Result<()> {
        let new: Vec<(&String, Stamp)> = paths
            .iter()
            .map(|path| (path, stamp(path)))
            .filter(|(path, now)| self.checked.get(*path).is_none_or(|(then, _)| then != now))
            .collect();
        if new.is_empty() {
            return Ok(());
        }

        let files: Vec<&str> = new.iter().map(|(path, _)| path.as_str()).collect();
        let answers = run(Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(CHECK_SIGNATURES)
            // PowerShell 7 leaves its own module folders in here, and they break this older one
            .env_remove("PSModulePath")
            .env("NETWATCH_FILES", files.join("|")))?;
        // One answer per file, in the same order. Anything else could mix them up.
        if answers.lines().count() != new.len() {
            return Err(Error::other("couldn't check the signatures"));
        }
        for ((path, now), answer) in new.into_iter().zip(answers.lines()) {
            self.checked
                .insert(path.clone(), (now, describe(answer, path)));
        }
        Ok(())
    }

    // For each process ID, what goes in [ ]: a signer, "hidden", "gone", or what's wrong.
    fn look_up<'a>(&mut self, pids: BTreeSet<&'a str>) -> Result<HashMap<&'a str, String>> {
        // Ask for every path first: a quick program may be gone in a moment
        let files: Vec<(&str, Result<String>)> = pids
            .into_iter()
            .filter(|pid| *pid != "4") // always Windows itself, with no file to check
            .map(|pid| (pid, program_file(pid.parse().unwrap_or(0))))
            .collect();
        let paths = files.iter().filter_map(|(_, file)| file.as_ref().ok());
        self.check(&paths.cloned().collect())?;

        Ok(files
            .into_iter()
            .map(|(pid, file)| {
                let who = match file {
                    Ok(path) => self.checked[&path].1.clone(),
                    Err(e) if e.raw_os_error() == Some(ACCESS_DENIED) => "hidden".to_string(),
                    Err(_) => "gone".to_string(),
                };
                (pid, who)
            })
            .collect())
    }
}

// Give back everything connected right now (see parse for the shape).
pub fn snapshot(signers: &mut Signers) -> Result<BTreeMap<String, String>> {
    let list_programs = || run(Command::new("tasklist").args(["/svc", "/fo", "csv", "/nh"]));
    let mut tasks = list_programs()?;
    let net = run(Command::new("netstat").arg("-ano"))?;

    // Windows always has a few ports open. If we can't see any, we can't see connections either.
    if !net.contains("LISTENING") {
        return Err(Error::other("can't read netstat (is Windows in English?)"));
    }
    let pids = connections(&net).into_iter().map(|(_, _, pid)| pid);
    let who = signers.look_up(pids.collect())?;

    // A program can start between those two commands. If one has no name, look again.
    if parse(&tasks, &net, &who)
        .keys()
        .any(|k| k.starts_with("unknown "))
    {
        tasks += &list_programs()?;
    }
    Ok(parse(&tasks, &net, &who))
}

// The open connections in netstat's text: our address, their address, process ID.
fn connections(net: &str) -> Vec<(&str, &str, &str)> {
    let mut found = Vec::new();
    for line in net.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if let ["TCP", local, remote, "ESTABLISHED", pid] = cols[..]
            // Skip this PC talking to itself
            && !remote.starts_with("127.")
            && !remote.starts_with("[::1]")
        {
            found.push((local, remote, pid));
        }
    }
    found
}

// Read the text from tasklist and netstat, as short name -> full line:
//   "chrome.exe [Google LLC] 443" -> "chrome.exe [Google LLC] 443 to 142.250.72.14"
//   "svchost.exe (BITS) [hidden] 80" -> "svchost.exe (BITS) [hidden] 80 to 142.250.72.14"
//   "System IN 445 from 192.168.1.20" -> the same text
fn parse(tasks: &str, net: &str, who: &HashMap<&str, String>) -> BTreeMap<String, String> {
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
    for (local, remote, pid) in connections(net) {
        // Split both "address:port" pairs, or skip the line
        let Some((_, my_port)) = local.rsplit_once(':') else {
            continue;
        };
        let Some((their_ip, their_port)) = remote.rsplit_once(':') else {
            continue;
        };

        let mut name = names.get(pid).map_or("unknown", String::as_str).to_string();
        if let Some(who) = who.get(pid) {
            name += &format!(" [{who}]");
        }
        let incoming = listening.contains(my_port);
        let (short, line) = describe_connection(&name, incoming, my_port, their_ip, their_port);
        now.insert(short, line);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, process};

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

    // Most tests are about names and ports, so they leave the signers out
    fn read(tasks: &str, net: &str) -> BTreeMap<String, String> {
        parse(tasks, net, &HashMap::new())
    }

    #[test]
    fn outgoing_is_saved_by_port_not_address() {
        let now = read(TASKS, NET);
        assert_eq!(now["chrome.exe 443"], "chrome.exe 443 to 203.0.113.9");
    }

    #[test]
    fn incoming_shows_our_port_and_who_connected() {
        let now = read(TASKS, NET);
        assert!(now.contains_key("System IN 445 from 192.168.1.20"));
    }

    #[test]
    fn incoming_ignores_the_other_sides_random_port() {
        let later = NET.replace("34006", "51877");
        assert_eq!(read(TASKS, NET), read(TASKS, &later));
    }

    #[test]
    fn ipv6_addresses_work() {
        let now = read(TASKS, NET);
        assert_eq!(now["chrome.exe 8443"], "chrome.exe 8443 to [2001:db8::9]");
    }

    #[test]
    fn skips_this_pc_closed_connections_and_udp() {
        // Only the three real connections above should be left
        assert_eq!(read(TASKS, NET).len(), 3);
    }

    #[test]
    fn a_program_we_cannot_name_is_still_reported() {
        let now = read("", NET);
        assert!(now.contains_key("unknown 443"));
    }

    #[test]
    fn svchost_says_which_service_it_is() {
        let net = "TCP 192.168.1.5:50115 203.0.113.9:80 ESTABLISHED 1200";
        assert!(read(TASKS, net).contains_key("svchost.exe (BITS) 80"));
    }

    #[test]
    fn the_code_added_at_each_sign_in_is_dropped() {
        let net = "TCP 192.168.1.5:50115 203.0.113.9:443 ESTABLISHED 1210";
        assert!(read(TASKS, net).contains_key("svchost.exe (CDPUserSvc,Net_Helper) 443"));
    }

    #[test]
    fn svchost_with_no_service_stands_out() {
        let net = "TCP 192.168.1.5:50115 203.0.113.9:443 ESTABLISHED 1220";
        assert!(read(TASKS, net).contains_key("svchost.exe (no service) 443"));
    }

    #[test]
    fn other_services_keep_their_plain_name() {
        let net = "TCP 192.168.1.5:50116 192.168.1.30:80 ESTABLISHED 1300";
        assert!(read(TASKS, net).contains_key("spoolsv.exe 80"));
    }

    #[test]
    fn a_second_look_can_name_a_new_program() {
        let net = "TCP 192.168.1.5:50117 203.0.113.9:443 ESTABLISHED 5000";
        assert!(read(TASKS, net).contains_key("unknown 443"));

        let both = format!("{TASKS}\"curl.exe\",\"5000\",\"N/A\"\r\n");
        assert!(read(&both, net).contains_key("curl.exe 443"));
    }

    #[test]
    fn the_signer_tells_a_fake_from_the_real_one() {
        let net = "TCP 192.168.1.5:50111 203.0.113.9:443 ESTABLISHED 4321";
        let real = HashMap::from([(
            "4321",
            describe("Valid|Google LLC", r"C:\Chrome\chrome.exe"),
        )]);
        let fake = HashMap::from([("4321", describe("NotSigned|", r"C:\Temp\chrome.exe"))]);

        assert!(parse(TASKS, net, &real).contains_key("chrome.exe [Google LLC] 443"));
        let fake = parse(TASKS, net, &fake);
        assert!(fake.contains_key(r"chrome.exe [NotSigned: c:\temp\chrome.exe] 443"));
    }

    #[test]
    fn only_a_valid_signature_counts() {
        // A real certificate on a file that was changed afterwards
        let changed = describe("HashMismatch|Google LLC", "a.exe");
        assert_eq!(changed, "HashMismatch: a.exe");
        assert_eq!(describe("Valid|", "a.exe"), "Valid: a.exe"); // no signer's name
        assert_eq!(describe("|", "a.exe"), "NotChecked: a.exe");
        assert_eq!(describe("", "a.exe"), "NotChecked: a.exe");
    }

    // These two ask the real Windows, about files that never change

    #[test]
    fn windows_says_which_file_a_program_came_from() {
        let me = env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap();
        assert!(program_file(process::id()).unwrap().ends_with(name));
        assert!(program_file(0).is_err());
    }

    #[test]
    fn windows_says_who_signed_a_file() {
        let cmd = r"C:\Windows\System32\cmd.exe".to_string();
        let me = env::current_exe().unwrap().to_str().unwrap().to_string();
        let mut signers = Signers::default();
        signers
            .check(&BTreeSet::from([cmd.clone(), me.clone()]))
            .unwrap();
        assert_eq!(signers.checked[&cmd].1, "Microsoft Windows");
        assert!(signers.checked[&me].1.starts_with("NotSigned: "));
    }
}
