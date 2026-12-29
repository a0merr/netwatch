// The Linux half of netwatch: who is connected right now?
//
// Linux answers in text files under /proc, so there's no command to run and no "unsafe":
//   1. /proc/net/tcp and tcp6 list every connection. Each one has a socket number.
//   2. /proc/<pid>/fd has a link for everything a program has open, like "socket:[31337]".
// Match the numbers, and you know which program owns which connection.
//
// Run it as root. Without that, Linux only shows you your own programs, and the rest are all
// "unknown [hidden]".

use crate::describe_connection; // "crate" is this project: that function is in main.rs
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, SocketAddr};

pub const DESK: &str = "Netwatch (Linux)"; // our name in Agent HQ. Same name = same desk as Windows

const ESTABLISHED: u8 = 0x01; // Linux's code for "connected"
const LISTENING: u8 = 0x0A; // Linux's code for "waiting for someone to connect"

// Socket number -> program, like "curl [/usr/bin/curl]". Answers are kept until the connection
// closes, so a quiet laptop doesn't search every program again every 2 seconds.
#[derive(Default)] // lets main.rs start with an empty one: Programs::default()
pub struct Programs(HashMap<u64, String>);

// One line of /proc/net/tcp
struct Socket {
    local: SocketAddr, // an address and a port together
    remote: SocketAddr,
    state: u8,
    number: u64,
}

// Give back everything connected right now, as short name -> full line.
// "&mut" means this function may change the caller's Programs, not just read it.
pub fn snapshot(programs: &mut Programs) -> Result<BTreeMap<String, String>> {
    let sockets = read_sockets()?; // "?" means: if that failed, stop here and pass the error up
    let open: BTreeSet<u64> = connections(&sockets).map(|s| s.number).collect();

    // Forget the ones that closed, then look up only the new ones
    programs.0.retain(|number, _| open.contains(number));
    let new = open
        .into_iter()
        .filter(|number| !programs.0.contains_key(number))
        .collect();
    programs.0.extend(find_programs(&new)?);

    Ok(describe(&sockets, &programs.0))
}

fn read_sockets() -> Result<Vec<Socket>> {
    let mut sockets = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            // IPv6 can be turned off, and then its file isn't there
            Err(e) if e.kind() == ErrorKind::NotFound && path.ends_with('6') => continue,
            Err(e) => return Err(Error::other(format!("{path}: {e}"))),
        };
        // A line we can't read is a problem. Skipping it could hide a connection.
        let found = parse(&text).ok_or_else(|| Error::other(format!("can't understand {path}")))?;
        sockets.extend(found);
    }
    Ok(sockets)
}

// Read the text of /proc/net/tcp. The columns we need, counting from 0:
//   1 = our address, 2 = their address, 3 = state, 9 = socket number
fn parse(text: &str) -> Option<Vec<Socket>> {
    text.lines()
        .skip(1) // the headings
        .map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // On an Option, "?" means: if there's nothing here, give back None
            Some(Socket {
                local: address(cols.get(1)?)?,
                remote: address(cols.get(2)?)?,
                state: u8::from_str_radix(cols.get(3)?, 16).ok()?,
                number: cols.get(9)?.parse().ok()?,
            })
        })
        .collect() // one None among the lines makes the whole answer None
}

// Linux writes addresses in hex: "0100007F:1F90" is 127.0.0.1 port 8080.
fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let mut bytes = Vec::new();
    for start in (0..ip.len()).step_by(8) {
        // Every 8 digits are one number. Its bytes, as this computer stores them, are the address.
        let part = u32::from_str_radix(ip.get(start..start + 8)?, 16).ok()?;
        bytes.extend(part.to_ne_bytes());
    }
    // 4 bytes is IPv4, 16 is IPv6
    let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(four) => IpAddr::from(four),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?),
    };
    // A program using IPv6 sees IPv4 as "::ffff:192.168.1.20". to_canonical makes it plain again.
    let port = u16::from_str_radix(port, 16).ok()?;
    Some(SocketAddr::new(ip.to_canonical(), port))
}

// The open connections, without this PC talking to itself. Number 0 means no program has picked
// the connection up yet. It gets a real number when one does, so the next check sees it.
fn connections(sockets: &[Socket]) -> impl Iterator<Item = &Socket> {
    sockets
        .iter()
        .filter(|s| s.state == ESTABLISHED && s.number != 0 && !s.remote.ip().is_loopback())
}

// Find the program behind each of these socket numbers.
fn find_programs(wanted: &BTreeSet<u64>) -> Result<HashMap<u64, String>> {
    let mut found = HashMap::new();
    if wanted.is_empty() {
        return Ok(found);
    }

    // The folders in /proc with a number for a name are the running programs
    let mut pids: Vec<u32> = fs::read_dir("/proc")?
        .flatten()
        .filter_map(|folder| folder.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort(); // programs can share a socket, so always pick the same one: the lowest

    let mut refused = false;
    for pid in pids {
        let links = match fs::read_dir(format!("/proc/{pid}/fd")) {
            Ok(links) => links,
            Err(e) => {
                refused |= e.kind() == ErrorKind::PermissionDenied;
                continue; // someone else's program, or it just finished
            }
        };
        for link in links.flatten() {
            if let Ok(target) = fs::read_link(link.path())
                && let Some(number) = socket_number(&target.to_string_lossy())
                && wanted.contains(&number)
            {
                found.entry(number).or_insert_with(|| program(pid));
            }
        }
    }

    // Report the ones we couldn't match too
    let missing = if refused { "hidden" } else { "gone" };
    for number in wanted {
        found
            .entry(*number)
            .or_insert_with(|| format!("unknown [{missing}]"));
    }
    Ok(found)
}

// "socket:[31337]" -> 31337. Other links are files, pipes and so on.
fn socket_number(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

fn program(pid: u32) -> String {
    match fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) => name_and_path(&path.to_string_lossy()),
        Err(_) => "unknown [gone]".to_string(),
    }
}

// "/usr/bin/curl" -> "curl [/usr/bin/curl]"
// A program can rename itself while it runs, but it can't change where its file is. So a fake
// curl in /tmp shows up as "curl [/tmp/curl]".
fn name_and_path(path: &str) -> String {
    // File names can contain a line break here, and our lists have one item per line. Left in,
    // it could slip a second, made-up item onto the list.
    let path = path.replace(char::is_control, "?");

    // Snaps move to a new numbered folder with every update: /snap/firefox/5678/usr/...
    let mut parts: Vec<&str> = path.split('/').collect();
    if let ["", "snap", _name, revision, ..] = &mut parts[..] {
        *revision = "current";
    }
    let path = parts.join("/");

    // Linux adds " (deleted)" if the file is gone. Normal after an update, but malware does it
    // to hide, so it stays in the [ ].
    let file = path.trim_end_matches(" (deleted)");
    let name = file.rsplit('/').next().unwrap_or(file);
    format!("{name} [{path}]")
}

// Turn the sockets into the same lines the Windows half makes.
fn describe(sockets: &[Socket], programs: &HashMap<u64, String>) -> BTreeMap<String, String> {
    // Ports this PC answers on
    let listening: HashSet<u16> = sockets
        .iter()
        .filter(|s| s.state == LISTENING)
        .map(|s| s.local.port())
        .collect();

    connections(sockets)
        .map(|s| {
            let name = programs.get(&s.number).map_or("unknown", String::as_str);
            let their_ip = match s.remote.ip() {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("[{ip}]"),
            };
            let my_port = s.local.port();
            describe_connection(
                name,
                listening.contains(&my_port),
                &my_port.to_string(),
                &their_ip,
                &s.remote.port().to_string(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::{env, process};

    // Shaped like the real file, with made-up addresses. In order: listening on 22, curl out to
    // 203.0.113.9:443, sshd in from 192.168.1.20, this PC to itself, closing, not picked up yet.
    const TCP: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0
   1: 0501A8C0:C3BF 097100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 101 1 0
   2: 0501A8C0:0016 1401A8C0:84D6 01 00000000:00000000 00:00000000 00000000     0        0 102 1 0
   3: 0100007F:C3C1 0100007F:1F40 01 00000000:00000000 00:00000000 00000000  1000        0 103 1 0
   4: 0501A8C0:C3C2 097100CB:0050 06 00000000:00000000 00:00000000 00000000     0        0 0 3 0
   5: 0501A8C0:0016 1401A8C0:84D7 01 00000000:00000000 00:00000000 00000000     0        0 0 1 0
";

    fn read(text: &str) -> BTreeMap<String, String> {
        let programs = HashMap::from([
            (101, name_and_path("/usr/bin/curl")),
            (102, name_and_path("/usr/sbin/sshd")),
        ]);
        describe(&parse(text).unwrap(), &programs)
    }

    #[test]
    fn only_real_connections_are_listed() {
        let lines: Vec<String> = read(TCP).into_values().collect();
        assert_eq!(
            lines,
            [
                "curl [/usr/bin/curl] 443 to 203.0.113.9",
                "sshd [/usr/sbin/sshd] IN 22 from 192.168.1.20",
            ]
        );
    }

    #[test]
    fn a_connection_with_no_program_is_still_reported() {
        let now = read(&TCP.replace(" 101 ", " 999 "));
        assert!(now.contains_key("unknown 443"));
    }

    #[test]
    fn a_line_we_cannot_read_is_a_problem() {
        assert!(parse(&TCP.replace("097100CB", "09710")).is_none());
        assert!(parse("headings\n 0: 0501A8C0:0016").is_none());
    }

    #[test]
    fn addresses_are_read_from_hex() {
        let read = |text| address(text).unwrap().to_string();
        assert_eq!(read("0100007F:1F90"), "127.0.0.1:8080");
        assert_eq!(
            read("B80D0120000000000000000009000000:01BB"),
            "[2001:db8::9]:443"
        );
        // IPv4 seen through an IPv6 socket
        assert_eq!(
            read("0000000000000000FFFF00001401A8C0:0016"),
            "192.168.1.20:22"
        );
    }

    #[test]
    fn the_path_tells_a_fake_from_the_real_one() {
        assert_eq!(name_and_path("/usr/bin/curl"), "curl [/usr/bin/curl]");
        assert_eq!(name_and_path("/tmp/curl"), "curl [/tmp/curl]");
        assert_eq!(
            name_and_path("/tmp/curl (deleted)"),
            "curl [/tmp/curl (deleted)]"
        );
    }

    #[test]
    fn a_snap_keeps_its_name_after_an_update() {
        let old = name_and_path("/snap/firefox/5678/usr/lib/firefox/firefox");
        let new = name_and_path("/snap/firefox/5701/usr/lib/firefox/firefox");
        assert_eq!(old, new);
        // Only the real /snap folder: anyone can make one in /tmp
        assert!(name_and_path("/tmp/snap/firefox/5678/firefox").contains("5678"));
    }

    #[test]
    fn a_file_name_cannot_add_a_line_to_our_lists() {
        assert_eq!(name_and_path("/tmp/a\nb"), "a?b [/tmp/a?b]");
    }

    // This one asks the real Linux, about this test itself
    #[test]
    fn linux_says_which_program_owns_a_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sockets = read_sockets().unwrap();
        let ours = sockets
            .iter()
            .find(|s| s.state == LISTENING && s.local.port() == port)
            .unwrap();

        let found = find_programs(&BTreeSet::from([ours.number])).unwrap();
        let me = env::current_exe().unwrap();
        assert_eq!(found[&ours.number], name_and_path(me.to_str().unwrap()));
        assert_eq!(program(process::id()), found[&ours.number]);
    }
}
