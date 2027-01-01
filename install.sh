#!/usr/bin/env bash
# Install netwatch as a Linux service, or update it after a "git pull".
#
#   ./install.sh
#
# Run it as yourself. It asks for sudo when it needs to put files in place.
set -euo pipefail # stop at the first problem instead of carrying on half-installed
cd "$(dirname "$0")"

BIN=/usr/local/bin/netwatch
LISTS=/var/lib/netwatch
SETTINGS=/etc/netwatch.env # Agent HQ address and token, readable by root only

stop() {
    echo "$1" >&2
    exit 1
}

# ---- Check everything first, before changing anything ----

[[ -d /run/systemd/system ]] || stop "This needs Linux with systemd."
((EUID != 0)) || stop "Run it without sudo: ./install.sh (it asks for sudo when it needs it)"
PATH="$PATH:$HOME/.cargo/bin" # where Rust installs itself
command -v cargo >/dev/null || stop "Rust isn't installed. Get it from https://rustup.rs"
if ! command -v cc >/dev/null || ! pkg-config --exists openssl 2>/dev/null; then
    stop "Run this first: sudo apt install build-essential pkg-config libssl-dev"
fi

# ---- Build as you, then install as root ----

cargo build --release --locked
sudo install -m 755 target/release/netwatch "$BIN"
sudo install -m 644 netwatch.service /etc/systemd/system/netwatch.service
sudo mkdir -p "$LISTS"
sudo systemctl daemon-reload
cd "$LISTS" # netwatch keeps its lists in the folder it runs from

# ---- First time only: Agent HQ ----

if ! sudo test -e "$SETTINGS"; then
    echo
    read -rp "Agent HQ address, or Enter to go without alerts: " url
    if [[ -n $url ]]; then
        read -rsp "Agent HQ token (it won't show while you type): " token
        echo
        # Sent through a pipe, so the token never shows up in the list of running programs
        printf 'HQ_URL=%s\nHQ_TOKEN=%s\n' "$url" "$token" |
            sudo sh -c "umask 077 && cat > $SETTINGS"
    fi
fi

# ---- First time only: decide what's normal ----

# "learn" trusts whatever is connected at that moment, not what you just read. So check the
# saved list against the one on screen, and ask again if something slipped in between.
same_as_shown() {
    local entry
    while IFS= read -r entry || [[ -n $entry ]]; do
        [[ $'\n'"$shown"$'\n' == *$'\n'"NEW  $entry"[[:space:]]* ]] || return 1
    done < <(sudo cat baseline.txt)
}

if ! sudo test -e baseline.txt; then
    echo
    read -rp "Open the apps you normally use, then press Enter. "
    while true; do
        echo
        shown=$(sudo "$BIN")
        echo "$shown"
        echo
        read -rp "Do you recognize all of these, and trust them? [y/N] " answer
        [[ $answer == [yY]* ]] || stop "Nothing was trusted, and netwatch isn't running. Look into the ones you don't know, then run ./install.sh again."
        sudo "$BIN" learn
        same_as_shown && break
        sudo rm baseline.txt
        echo "Something new connected while you were reading. Here's the list again."
    done
fi

# ---- Start it now, and at every boot ----

sudo systemctl enable netwatch
sudo systemctl restart netwatch # "restart" also starts it, and picks up a new version
sleep 3
if ! systemctl is-active --quiet netwatch; then
    sudo journalctl -u netwatch -n 20 --no-pager
    stop "netwatch didn't stay running. The lines above should say why."
fi

echo
echo "netwatch is running, and will start by itself at every boot."
echo "To see what's waiting for a decision:  cd $LISTS && sudo netwatch pending"
