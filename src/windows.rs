// The Windows half of netwatch: who is connected right now, and who signed each program?

use crate::{describe_connection, python_script};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io::{Error, Result};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;
use std::time::SystemTime;

pub const DESK: &str = "Netwatch"; // our name in Agent HQ
pub const ALWAYS_ON: bool = true; // a desktop PC, so a missing report means something is wrong

const NO_WINDOW: u32 = 0x0800_0000; // Windows' code for "don't open a window"
const ASK_NAME: u32 = 0x1000; // Windows' code for "I only want to ask which program this is"
const COMMAND_LINE: u32 = 60; // Windows' code for "how was this program started?"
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

// Four functions that Windows itself provides. Rust can't check code outside Rust,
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

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: *mut c_void,
        question: u32,
        answer: *mut c_void,
        room: u32,
        used: *mut u32,
    ) -> i32;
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

// Ask Windows which file a running program came from, and the command that started it.
// Both come from one visit, so they're sure to be about the same program.
fn program(pid: u32) -> Result<(String, String)> {
    let mut text = vec![0u16; 32_768]; // room for the longest path Windows allows
    let mut length = text.len() as u32;
    let mut started = vec![0u64; 8_200]; // room for the longest command, 64 KB
    // Safe because: we check that we got the process before using it, we tell Windows how much
    // room each answer has, and we close the process once, when we're done with it.
    unsafe {
        let process = OpenProcess(ASK_NAME, 0, pid);
        if process.is_null() {
            return Err(Error::last_os_error());
        }
        let found = QueryFullProcessImageNameW(process, 0, text.as_mut_ptr(), &mut length);
        let problem = Error::last_os_error();
        let asked = NtQueryInformationProcess(
            process,
            COMMAND_LINE,
            started.as_mut_ptr().cast(), // "cast" passes it on without saying what's in it
            size_of_val(&started[..]) as u32,
            ptr::null_mut(), // we don't need to know how much room it used
        );
        CloseHandle(process);
        if found == 0 {
            return Err(problem);
        }
        if asked < 0 {
            started.fill(0); // it wouldn't say, so make sure we read nothing
        }
    }
    let file = String::from_utf16_lossy(&text[..length as usize]);
    Ok((file, command_line(&started).unwrap_or_default()))
}

// Read Windows' answer about a command line. First comes how many bytes the text has, then the
// text starts after two pointer-sized pieces (16 bytes on a normal 64-bit PC).
fn command_line(answer: &[u64]) -> Option<String> {
    let bytes: Vec<u8> = answer.iter().flat_map(|part| part.to_ne_bytes()).collect();
    let length = u16::from_ne_bytes([*bytes.first()?, *bytes.get(1)?]) as usize;
    let start = 2 * size_of::<usize>();
    // "get" gives back None if the text would run past the end, instead of crashing
    let letters: Vec<u16> = bytes
        .get(start..start + length)?
        .as_chunks::<2>() // each letter is 2 bytes
        .0
        .iter()
        .map(|pair| u16::from_ne_bytes(*pair))
        .collect();
    Some(String::from_utf16_lossy(&letters))
}

// Python, node and bun run other people's scripts, so trusting the program would trust them all.
// For those, say which script it is. Every other program gives back None.
// A program can rewrite its own command line, so this is a good label, but not proof.
// shortcut: Windows doesn't easily say which folder a program runs in, so "python backup.py"
// is only known as "backup.py". Look the folder up if two scripts ever get mixed up.
fn script(file: &str, line: &str) -> Option<String> {
    let name = file.rsplit('\\').next().unwrap_or(file).to_lowercase();
    let is_python = name.starts_with("python");
    if !is_python && !["node.exe", "bun.exe", "bunx.exe"].contains(&name.as_str()) {
        return None;
    }
    let words = split_words(line);
    let after_program = words.iter().skip(1).map(String::as_str);
    let script = if words.is_empty() {
        // Don't fall back to the plain name: that one might be trusted already
        "unknown script".to_string()
    } else if is_python {
        python_script(after_program, str::to_string)
    } else {
        // "bunx cowsay" is short for "bun x cowsay"
        let x = (name == "bunx.exe").then_some("x");
        js_script(x.into_iter().chain(after_program), name != "node.exe")
    };
    // Windows ignores upper and lower case in file names. A line break could slip a second,
    // made-up item onto our lists, which have one item per line.
    Some(script.to_lowercase().replace(char::is_control, "?"))
}

// Split a command into words. Quotes keep a path with spaces in one piece.
fn split_words(line: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut quoted = false;
    for letter in line.chars() {
        match letter {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => words.push(String::new()),
            _ => words.last_mut().unwrap().push(letter), // there's always at least one word
        }
    }
    words.retain(|word| !word.is_empty()); // two spaces in a row leave an empty one
    words
}

// The options that have a value after them, like "--title web". Without these lists, "web" would
// pass for the script.
// shortcut: these are from node 25 and bun 1.3. Add new ones if a value shows up as a script.
#[rustfmt::skip] // one per line would take a page
const NODE_VALUES: &[&str] = &[
    "-C", "-r", "--allow-fs-read", "--allow-fs-write", "--build-sea", "--build-snapshot-config",
    "--conditions", "--cpu-prof-dir", "--cpu-prof-interval", "--cpu-prof-name", "--debug-port",
    "--diagnostic-dir", "--disable-proto", "--disable-warning", "--dns-result-order", "--env-file",
    "--env-file-if-exists", "--experimental-config-file", "--experimental-loader",
    "--experimental-sea-config", "--experimental-test-isolation", "--heap-prof-dir",
    "--heap-prof-interval", "--heap-prof-name", "--heapsnapshot-near-heap-limit",
    "--heapsnapshot-signal", "--icu-data-dir", "--import", "--input-type", "--inspect-port",
    "--inspect-publish-uid", "--loader", "--localstorage-file", "--max-http-header-size",
    "--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout",
    "--openssl-config", "--redirect-warnings", "--report-dir", "--report-directory",
    "--report-filename", "--report-signal", "--require", "--secure-heap", "--secure-heap-min",
    "--security-revert", "--security-reverts", "--snapshot-blob", "--test-concurrency",
    "--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
    "--test-coverage-include", "--test-coverage-lines", "--test-global-setup", "--test-isolation",
    "--test-name-pattern", "--test-reporter", "--test-reporter-destination",
    "--test-rerun-failures", "--test-shard", "--test-skip-pattern", "--test-timeout", "--title",
    "--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
    "--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size",
    "--watch-kill-signal", "--watch-path",
];
#[rustfmt::skip]
const BUN_VALUES: &[&str] = &[
    "-F", "-d", "-l", "-r", "-u", "--conditions", "--console-depth", "--cpu-prof-dir",
    "--cpu-prof-interval", "--cpu-prof-name", "--cron-period", "--cron-title", "--cwd", "--define",
    "--dns-result-order", "--drop", "--elide-lines", "--env-file", "--extension-order", "--feature",
    "--fetch-preconnect", "--filter", "--heap-prof-dir", "--heap-prof-name", "--import",
    "--install", "--jsx-factory", "--jsx-fragment", "--jsx-import-source", "--jsx-runtime",
    "--loader", "--main-fields", "--max-http-header-size", "--origin", "--port", "--preload",
    "--require", "--shell", "--title", "--tsconfig-override", "--unhandled-rejections",
    "--user-agent",
];
const BUN_X_VALUES: &[&str] = &["-p", "--package"];
#[rustfmt::skip]
const BUN_ADD_VALUES: &[&str] = &[
    "--backend", "--ca", "--cache-dir", "--cafile", "--concurrent-scripts", "--cpu", "--cwd",
    "--filter", "--linker", "--minimum-release-age", "--network-concurrency", "--omit", "--os",
    "--registry",
];

// The packages "bun add" was asked for, each with a space before it:
//   -d zod left-pad               -> " zod left-pad"
//   https://me:password@x.com/a   -> " https://x.com/a"
fn packages<'a>(mut words: impl Iterator<Item = &'a str>) -> String {
    let mut found = String::new();
    while let Some(word) = words.next() {
        if word.starts_with('-') {
            if BUN_ADD_VALUES.contains(&word) {
                words.next(); // step over its value
            }
        } else if let Some((kind, link)) = word.split_once("://") {
            // Leave out what can hold a password: before the @, and after the ?
            let link = link.split('?').next().unwrap_or_default();
            let (host, path) = link.split_once('/').unwrap_or((link, ""));
            let host = host.rsplit('@').next().unwrap_or_default();
            found += &format!(" {kind}://{host}/{path}");
        } else {
            found += &format!(" {word}");
        }
    }
    found
}

// The same as python_script, for node and bun:
//   server.js --port 80  -> "server.js"
//   -e "console.log(1)"  -> "-e"
//   --run build          -> "--run build" (node runs "build" from package.json)
//   run worker.ts        -> "worker.ts" (bun only)
//   x cowsay             -> "x cowsay" (bun only)
//   add zod              -> "add zod" (bun only)
//   x add cowsay@latest  -> "x add cowsay@latest" (how bunx downloads it)
//   inspect app.js       -> "inspect app.js" (node's debugger)
fn js_script<'a>(words: impl IntoIterator<Item = &'a str>, is_bun: bool) -> String {
    let mut values = if is_bun { BUN_VALUES } else { NODE_VALUES };
    let mut commands = is_bun; // can the next word be one of bun's own commands?
    let mut before = ""; // "x " once we've seen "bun x", or "inspect " after "node inspect"
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            match word {
                "run" if commands && before.is_empty() => {
                    commands = false; // "bun run add" is a script called "add"
                    continue;
                }
                "x" if commands && before.is_empty() => {
                    (values, before) = (BUN_X_VALUES, "x ");
                    continue;
                }
                "inspect" if !is_bun && before.is_empty() => {
                    before = "inspect ";
                    continue;
                }
                "add" if commands => return format!("{before}add{}", packages(words)),
                "a" if commands && before.is_empty() => return format!("add{}", packages(words)),
                "install" | "i" if commands && before.is_empty() => {
                    return format!("install{}", packages(words));
                }
                _ => return format!("{before}{word}"),
            }
        }
        // The value can be the next word, or in the same one: "--title=web"
        let (option, value) = match word.split_once('=') {
            Some((option, value)) => (option, Some(value)),
            None => (word, None),
        };
        let option = option.replace('_', "-"); // node takes "--env_file" too
        if values.contains(&option.as_str()) {
            if value.is_none() {
                words.next(); // step over it
            }
        } else if before != "x " {
            let is_code = option.starts_with("-e") || option.starts_with("-p"); // also "-pe"
            if is_code || option == "--eval" || option == "--print" {
                return format!("{before}-e");
            }
            if option == "--run" && !is_bun {
                let name = value.or_else(|| words.next()).unwrap_or_default();
                return format!("--run {name}");
            }
        }
    }
    format!("{before}no script")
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

    // For each process ID, what goes after the name: "[Google LLC]", or for a program that runs
    // scripts, "(backup.py) [Python Software Foundation]". In [ ] is a signer, "hidden", "gone",
    // or what's wrong.
    fn look_up<'a>(&mut self, pids: BTreeSet<&'a str>) -> Result<HashMap<&'a str, String>> {
        // Ask about every program first: a quick one may be gone in a moment
        let files: Vec<(&str, Result<(String, String)>)> = pids
            .into_iter()
            .filter(|pid| *pid != "4") // always Windows itself, with no file to check
            .map(|pid| (pid, program(pid.parse().unwrap_or(0))))
            .collect();
        let paths = files.iter().filter_map(|(_, found)| found.as_ref().ok());
        self.check(&paths.map(|(path, _)| path.clone()).collect())?;

        Ok(files
            .into_iter()
            .map(|(pid, found)| {
                let who = match found {
                    Ok((path, line)) => {
                        let signer = &self.checked[&path].1;
                        match script(&path, &line) {
                            Some(script) => format!("({script}) [{signer}]"),
                            None => format!("[{signer}]"),
                        }
                    }
                    Err(e) if e.raw_os_error() == Some(ACCESS_DENIED) => "[hidden]".to_string(),
                    Err(_) => "[gone]".to_string(),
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
            name += &format!(" {who}");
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
            format!(
                "[{}]",
                describe("Valid|Google LLC", r"C:\Chrome\chrome.exe")
            ),
        )]);
        let fake = describe("NotSigned|", r"C:\Temp\chrome.exe");
        let fake = HashMap::from([("4321", format!("[{fake}]"))]);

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

    const PYTHON: &str = r"C:\Python312\python.exe";

    #[test]
    fn python_says_which_script_it_runs() {
        let read = |line| script(PYTHON, line).unwrap();
        assert_eq!(
            read(r"python  scripts\Watch.py --books a,b"),
            r"scripts\watch.py"
        );
        assert_eq!(
            read(r#""C:\Python312\python.exe" "C:\My Apps\a.py""#),
            r"c:\my apps\a.py"
        );
        assert_eq!(read("python -u -m http.server 80"), "-m http.server");
        assert_eq!(read(r#"python -c "print(1)""#), "-c");
        assert_eq!(read("python"), "no script");
        // A launcher is named together with what it starts, so trusting one doesn't trust the rest
        assert_eq!(
            read(r"python C:\hq\start.py C:\hq\log.txt C:\hq\Money.py --every 5"),
            r"c:\hq\start.py > c:\hq\money.py"
        );
        assert_eq!(read("python a.py --config=b.py"), "a.py");
        let hidden = script(r"C:\Python312\pythonw.exe", r"pythonw bot.py").unwrap();
        assert_eq!(hidden, "bot.py");
    }

    #[test]
    fn node_and_bun_say_which_script_they_run() {
        let node = |line| script(r"C:\Program Files\nodejs\node.exe", line).unwrap();
        let line =
            r#""C:\Program Files\nodejs\\node.exe"  "C:\nodejs\npx-cli.js" "-y" "server-pdf""#;
        assert_eq!(node(line), r"c:\nodejs\npx-cli.js");
        assert_eq!(node("node --no-warnings -r ./setup.js app.js"), "app.js");
        assert_eq!(node(r#"node -e "fetch('x')""#), "-e");

        let bun = |line| script(r"C:\Users\me\.bun\bin\bun.exe", line).unwrap();
        assert_eq!(bun("bun run worker.ts --port 1"), "worker.ts");
        assert_eq!(bun("bun x cowsay hi"), "x cowsay");
        assert_eq!(bun("bun"), "no script");

        // The value after an option isn't the script
        assert_eq!(node("node --title web app.js"), "app.js");
        assert_eq!(node("node --title=web app.js"), "app.js");
        assert_eq!(node("node --env_file .env -C dev app.js"), "app.js"); // _ works like -
        assert_eq!(bun("bun --port 4000 run -d A:1 worker.ts"), "worker.ts");
        // These two mean different things to node and bun
        assert_eq!(node("node --inspect app.js"), "app.js");
        assert_eq!(node("node -c app.js"), "app.js");
        assert_eq!(bun("bun -c app.js"), "app.js");
        assert_eq!(node("node x app.js"), "x");
        assert_eq!(node("node run app.js"), "run");
        assert_eq!(bun("bun x -p @angular/cli ng new"), "x ng");
        // Code can hold passwords, so it never goes in our lists
        assert_eq!(node(r#"node -pe "secret()""#), "-e");
        assert_eq!(node("node --eval=secret() app.js"), "-e");
        assert_eq!(bun("bun -esecret() app.js"), "-e");
        assert_eq!(node("node --run build"), "--run build");

        // The debugger isn't the script itself, so it gets its own name
        assert_eq!(node("node inspect app.js"), "inspect app.js");
        assert_eq!(node("node inspect --port=0 app.js"), "inspect app.js");
        assert_eq!(node("node --title web inspect app.js"), "inspect app.js");
        assert_eq!(node("node inspect -e secret()"), "inspect -e");
        assert_eq!(node("node ./inspect app.js"), "./inspect");
        assert_eq!(bun("bun inspect app.js"), "inspect");

        let bunx = |line| script(r"C:\Users\me\.bun\bin\bunx.exe", line).unwrap();
        assert_eq!(bunx("bunx --bun cowsay hi"), "x cowsay");
        assert_eq!(bunx("bunx -p @angular/cli ng new"), "x ng");
        assert_eq!(bunx("bunx"), "x no script");
        // How bunx downloads a package: trusting one must not trust them all
        let line = "bunx.exe add cowsay@latest --no-summary";
        assert_eq!(bunx(line), "x add cowsay@latest");

        // The same goes for adding one to a project
        assert_eq!(bun("bun add -d --cwd web zod left-pad"), "add zod left-pad");
        assert_eq!(bun("bun a --registry=http://x zod"), "add zod");
        assert_eq!(bun("bun add --registry http://me:secret@x zod"), "add zod");
        assert_eq!(bun("bun i zod"), "install zod");
        assert_eq!(bunx("bunx i zod"), "x i"); // a package called "i"
        assert_eq!(bun("bun install --production"), "install");
        // After "run" it's a script from package.json, and what follows is up to that script
        assert_eq!(bun("bun run add secret"), "add");
        assert_eq!(bun("bun run x secret"), "x");
        // A link can hold a password
        let line = "bun add https://me:secret@x.com/a.tgz?key=secret";
        assert_eq!(bun(line), "add https://x.com/a.tgz");
        let line = "bun add a@git+https://secret@x.com/me/a#v1";
        assert_eq!(bun(line), "add a@git+https://x.com/me/a#v1");
    }

    #[test]
    fn other_programs_have_no_script() {
        assert_eq!(
            script(r"C:\Chrome\chrome.exe", "chrome.exe backup.py"),
            None
        );
    }

    #[test]
    fn an_unknown_script_is_never_the_plain_name() {
        // "python.exe [signer]" may be on the normal list from an older version
        assert_eq!(script(PYTHON, "").unwrap(), "unknown script");
    }

    #[test]
    fn a_command_cannot_add_a_line_to_our_lists() {
        assert_eq!(script(PYTHON, "python \"a\nb.py\"").unwrap(), "a?b.py");
    }

    #[test]
    fn approving_one_script_does_not_trust_the_others() {
        let net = "TCP 192.168.1.5:50111 203.0.113.9:443 ESTABLISHED 4400";
        let tasks = "\"python.exe\",\"4400\",\"N/A\"";
        let who = HashMap::from([(
            "4400",
            "(backup.py) [Python Software Foundation]".to_string(),
        )]);
        let now = parse(tasks, net, &who);
        assert!(now.contains_key("python.exe (backup.py) [Python Software Foundation] 443"));
    }

    #[test]
    fn a_command_line_that_does_not_fit_is_ignored() {
        assert_eq!(command_line(&[0; 4]).unwrap(), "");
        assert_eq!(command_line(&[0xFFFF, 0, 0]), None); // says 65535 bytes, but has 8
        assert_eq!(command_line(&[]), None);
    }

    // These ask the real Windows, about this test itself and a file that never changes

    #[test]
    fn windows_says_how_a_program_was_started() {
        let (_, line) = program(process::id()).unwrap();
        let ours: Vec<String> = env::args().collect();
        assert_eq!(split_words(&line), ours);
    }

    #[test]
    fn windows_says_which_file_a_program_came_from() {
        let me = env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap();
        assert!(program(process::id()).unwrap().0.ends_with(name));
        assert!(program(0).is_err());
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
