# netwatch

[![CI](https://github.com/a0merr/netwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/a0merr/netwatch/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.88+-orange)
![Windows](https://img.shields.io/badge/windows-10%20%7C%2011-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small network monitor for a Windows desktop. It learns which programs normally use the network, then alerts you when a new one connects out or something connects in. About 380 lines of Rust in one file, plus tests.

It's the Windows partner to [secstatus](https://github.com/a0merr/secstatus), which does this job on Linux.

```
> cargo run -- watch
Watching. Press Ctrl+C to stop.
NEW  powershell.exe 22 to 203.0.113.9
NEW  System IN 445 from 192.168.1.20
```

*(Example values.)*

The first line is a program reaching out. The second, marked `IN`, is another device connecting to this PC.

## Install

Needs Windows 10 or 11 in English, and [Rust](https://rustup.rs) 1.88 or newer.

```powershell
git clone https://github.com/a0merr/netwatch
cd netwatch
cargo run -- learn      # save what's connected now as normal
cargo run -- watch      # check every 2 seconds
```

Read the list from a plain `cargo run` before you `learn`: anything already connected gets trusted.

## Commands

| Command | What it does |
|---|---|
| `cargo run` | check once and print anything new |
| `cargo run -- learn` | add everything connected right now to the normal list |
| `cargo run -- watch` | keep checking, and report each new thing once |
| `cargo run -- pending` | show what's waiting for a decision |
| `cargo run -- approve onedrive` | trust the waiting items whose line contains that word |
| `cargo run -- clear powershell` | drop them without trusting them: you're told again next time they connect |

You can `approve` and `clear` while `watch` is running. It re-reads the lists at every check.

The lists are two text files in the project folder, `baseline.txt` and `pending.txt`. Git ignores both, because they show what runs on your PC.

## Start it when you sign in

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

An alarm that fails quietly is worse than none, so:

- **If Agent HQ can't be reached,** the alert is sent again every minute until it gets through.
- **If a check fails,** netwatch tries again 2 seconds later. After 5 failures in a row, its desk shows the error.
- **If netwatch stops,** Agent HQ notices. It reports every 10 minutes and says when the next report is due, so a missing one gets flagged, usually within an hour.
- **Once you've decided on everything,** its desk goes back to "Watching".

## Why it works this way

- **It compares program and port, not address.** One browser can talk to many addresses, and they change all the time. `chrome.exe 443` stays the same.
- **It separates incoming from outgoing.** On an incoming connection, the other side's port is random, so saving it would set off a false alarm every time. netwatch checks which ports the PC is listening on, and records the local port and who connected instead.
- **It names the service behind `svchost.exe`.** Many Windows services run under that one name, and malware likes to borrow it. `svchost.exe (BITS) 80` can be approved without trusting the rest. One with no service behind it shows as `(no service)`, which is worth a look.
- **It keeps a waiting list.** Many connections last a second or two. By the time you look, there's nothing left to `learn`, so each one is saved until you approve or clear it.

## What it won't catch

- **It trusts names, not files.** Malware that calls itself `chrome.exe` looks like Chrome.
- **Services that share one `svchost.exe`.** netwatch lists them all, but can't tell which one connected.
- The name of a program that finishes in a split second. It shows as `unknown`.
- Connections that open and close between two checks.
- UDP, which includes the QUIC traffic that browsers use.
- Anything that was already connected when you ran `learn`.
- Any program running as you can stop it or edit its lists. It's an alarm for one desktop, not an EDR.

## Tests

```powershell
cargo test
```

They run on sample `tasklist` and `netstat` text, so they don't depend on what your PC is doing. GitHub runs them on Windows after every push.

## Next

- Check the program's path and signature, not only its name
- Ask Windows for connections directly, instead of reading `tasklist` and `netstat`

MIT license.
