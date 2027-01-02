# netwatch

[![CI](https://github.com/a0merr/netwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/a0merr/netwatch/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.88+-orange)
![Windows](https://img.shields.io/badge/windows-10%20%7C%2011-blue)
![Linux](https://img.shields.io/badge/linux-systemd-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small network monitor for Windows and Linux desktops. It learns which programs normally use the network, then alerts you when a new one connects out or something connects in. About 1,100 lines of Rust, plus tests.

![netwatch on Windows. The real Chrome is on the trusted list as Google LLC. A fake chrome.exe connects from a downloads folder, and netwatch reports it as not signed.](docs/demo-windows.gif)

*On Windows: the fake is a tiny unsigned program named `chrome.exe`.*

![netwatch in two terminal panes. It learns the real curl, then reports a copy running from /tmp and a Python script it hasn't seen. The script is approved, and the copy is left waiting.](docs/demo.gif)

*On Ubuntu: the fake is only a copy of the real `curl`, run from `/tmp`.*

On Linux it pairs well with [secstatus](https://github.com/a0merr/secstatus). secstatus sees each connection the moment it opens, but goes by the program's name. netwatch checks where the program's file is, so a fake `curl` in `/tmp` stands out.

```
> cargo run -- watch
Watching. Press Ctrl+C to stop.
NEW  chrome.exe [NotSigned: c:\users\me\downloads\chrome.exe] 443 to 203.0.113.9
NEW  System IN 445 from 192.168.1.20
```

*(Example values.)*

The first line is a program reaching out: it calls itself Chrome, but Google didn't sign it. The second, marked `IN`, is another device connecting to this PC.

On Windows, the part in `[ ]` says who made the program:

| Shows | Means |
|---|---|
| `[Google LLC]` | a valid signature, and whose it is |
| `[NotSigned: c:\...]` | no signature, so it goes by the file's location |
| `[HashMismatch: c:\...]` | the file was changed after it was signed. Look into this one |
| `[hidden]` | Windows won't say, which is normal for its own services |
| `[gone]` | it finished before netwatch could look |

Python, node and bun run other people's scripts, so for those it also names the script:

```
NEW  python.exe (scripts\backup.py) [Python Software Foundation] 443 to 203.0.113.9
```

Linux programs aren't signed that way, so there it says where the file is:

```
NEW  curl [/tmp/curl] 443 to 203.0.113.9
NEW  python3.14 (/home/me/backup.py) [/usr/bin/python3.14] 443 to 203.0.113.9
```

| Shows | Means |
|---|---|
| `[/usr/bin/curl]` | the program's file |
| `[/tmp/curl (deleted)]` | the file is gone. Normal right after an update, but malware does it to hide |
| `(/home/me/backup.py)` | the script Python is running |
| `[hidden]` | it belongs to another user, and netwatch isn't running as root |
| `[gone]` | the connection closed before netwatch could look |

## Install on Windows

Needs Windows 10 or 11 in English, and [Rust](https://rustup.rs) 1.88 or newer.

```powershell
git clone https://github.com/a0merr/netwatch
cd netwatch
cargo run -- learn      # save what's connected now as normal
cargo run -- watch      # check every 2 seconds
```

Read the list from a plain `cargo run` before you `learn`: anything already connected gets trusted.

**Coming from 0.2?** Python, node and bun now show which script they run, so you'll be asked about those once more. Their old entries, like `python.exe [Python Software Foundation] 443`, no longer match anything.

**Coming from 0.1?** The lists now include the signer, so old entries no longer match. Move `baseline.txt` away and `learn` again.

## Install on Linux

Needs systemd, [Rust](https://rustup.rs) 1.88 or newer, and on Ubuntu or Debian:

```bash
sudo apt install build-essential pkg-config libssl-dev
```

Then:

```bash
git clone https://github.com/a0merr/netwatch
cd netwatch
./install.sh
```

[The script](install.sh) builds netwatch, sets it up as a service that starts at every boot, and asks for your Agent HQ address if you use one. The first time, it shows what's connected and only trusts it if you say yes. If something new connects while you're reading, it shows you the list again instead of trusting it.

To update, run `git pull` and then `./install.sh` again. Your lists are kept. To remove it:

```bash
sudo systemctl disable --now netwatch
sudo rm /usr/local/bin/netwatch /etc/systemd/system/netwatch.service
sudo rm -r /var/lib/netwatch /etc/netwatch.env     # your lists and Agent HQ token
```

It runs as root, because Linux only shows other users' programs to root. The service gives up the root rights it doesn't need, and can't change system files.

## Commands

On Linux, run these from `/var/lib/netwatch` and write `sudo netwatch` in place of `cargo run --`.

| Command | What it does |
|---|---|
| `cargo run` | check once and print anything new |
| `cargo run -- learn` | add everything connected right now to the normal list |
| `cargo run -- watch` | keep checking, and report each new thing once |
| `cargo run -- pending` | show what's waiting for a decision |
| `cargo run -- approve onedrive` | trust the waiting items whose line contains that word or phrase |
| `cargo run -- clear powershell` | drop them without trusting them: you're told again next time they connect |

If more than one item matches, `approve` and `clear` list them and ask first. Put quotes around a phrase with brackets in it: `approve "(/home/me/backup.py)"`.

`learn` and `approve` won't trust an `unknown` program or an `(unknown script)`, because that would trust every one netwatch can't name on that port. You can still `clear` it.

You can `approve` and `clear` while `watch` is running. It re-reads the lists at every check.

The lists are two text files, `baseline.txt` and `pending.txt`, in the project folder (on Linux, in `/var/lib/netwatch`). Git ignores both, because they show what runs on your PC.

## Start it when you sign in (Windows)

The `--release` build opens no window, so it can run in the background. For the same reason it prints nothing: use `cargo run` for the commands above.

```powershell
cargo build --release
$dir = (Get-Location).Path
$action = New-ScheduledTaskAction -Execute "$dir\target\release\netwatch.exe" -Argument "watch" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName "Netwatch" -Action $action -Trigger $trigger -Settings $settings
Start-ScheduledTask -TaskName "Netwatch"
```

## Alerts (optional)

If `HQ_URL` and `HQ_TOKEN` are set, `watch` also sends each new item to [Agent HQ](https://github.com/a0merr/agent-hq-public), which passes it on to Discord or your phone. The token is read from the environment and never saved in the code. Without them, netwatch still works and keeps its waiting list.

On Linux, `install.sh` asks for both and saves them in `/etc/netwatch.env`, readable by root only. To change them, edit that file and run `sudo systemctl restart netwatch`. Linux reports as "Netwatch (Linux)", so each PC gets its own desk.

An alarm that fails quietly is worse than none, so:

- **If Agent HQ can't be reached,** the alert is sent again every minute until it gets through.
- **If a check fails,** netwatch tries again 2 seconds later. After 5 failures in a row, its desk shows the error.
- **If netwatch stops on Windows,** Agent HQ notices. It reports every 10 minutes and says when the next report is due, so a missing one gets flagged, usually within an hour.
- **If netwatch crashes on Linux,** systemd starts it again 10 seconds later. Agent HQ doesn't watch for missing reports there, because a sleeping laptop looks the same as a stopped netwatch. The catch: if someone turns it off, nothing tells you.
- **Once you've decided on everything,** its desk goes back to "Watching".

## Why it works this way

- **It compares program, signer and port, not address.** One browser can talk to many addresses, and they change all the time. `chrome.exe [Google LLC] 443` stays the same.
- **It goes by signer, not file location, when it can.** Many apps move to a new folder with every update, which would set off a false alarm each time.
- **It separates incoming from outgoing.** On an incoming connection, the other side's port is random, so saving it would set off a false alarm every time. netwatch checks which ports the PC is listening on, and records the local port and who connected instead.
- **It names the service behind `svchost.exe`.** Many Windows services run under that one name, and malware likes to borrow it. `svchost.exe (BITS) [hidden] 80` can be approved without trusting the rest. One with no service behind it shows as `(no service)`, which is worth a look.
- **It names the script behind Python, and on Windows behind node and bun too.** Every Python script runs as the same program. Naming the script means you can approve one without trusting the rest. If a script starts another one, like `start.py backup.py`, it names both. Only the script is kept, because the rest of a command can hold passwords.
- **It ignores a snap's version folder.** `/snap/firefox/5678/` changes with every update, so it's saved as `/snap/firefox/current/`.
- **It cleans up file names.** On Linux a file name can hold a line break, which could slip a made-up entry into the lists.
- **It keeps a waiting list.** Many connections last a second or two. By the time you look, there's nothing left to `learn`, so each one is saved until you approve or clear it.

## What it won't catch

- **What a trusted program is told to do.** Once `powershell.exe` is normal, so is every PowerShell script. On Linux that's still true for `node`, `bash` and others.
- **Two scripts with the same short name on Windows.** `python backup.py` is only known as `backup.py`, whichever folder it's in. Start it with its full path to tell them apart.
- **A script that lies about its name.** A program can rewrite its own command line. What's in `[ ]` is much harder to fake.
- **Docker containers on Linux.** Most have their own network, which netwatch doesn't look into.
- **Fakes of hidden programs.** For services marked `[hidden]`, there's only the name to go by. A copy that you run yourself normally shows its file, so it won't match.
- **Changes in memory.** It checks the file on disk, not the running program.
- **Services that share one `svchost.exe`.** netwatch lists them all, but can't tell which one connected.
- The name or signer of a program that finishes in a split second. It shows as `unknown` or `[gone]`.
- Connections that open and close between two checks.
- UDP, which includes the QUIC traffic that browsers use.
- Anything that was already connected when you ran `learn`.
- On Windows, any program running as you can stop it or edit its lists. On Linux that takes root. It's an alarm for one desktop, not an EDR.

## Tests

```
cargo test
```

Most run on sample text, so they don't depend on what your PC is doing. A few ask the real system about things that don't change. GitHub runs them on both Windows and Linux.

## Next

- Ask Windows for connections directly, instead of reading `tasklist` and `netstat`
- Name the script behind `node` and `bash` on Linux, and behind PowerShell on Windows

MIT license.
