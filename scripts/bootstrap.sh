#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PACKAGES=(
  base-devel cmake curl git jq pkgconf
  nodejs npm rust
  webkit2gtk-4.1 libsoup3 gtk3 openssl
  hyprpolkitagent
  nmap aircrack-ng reaver hydra hashcat exploitdb macchanger
  hcxtools hcxdumptool pixiewps bully mdk4 bettercap
  tcpdump iw wireless_tools bluez bluez-utils
  python-scapy python-cryptography intel-compute-runtime
)
printf '%s\n' "installing build and security tooling (metasploit is a separate opt-in package)"
sudo pacman -S --needed --noconfirm "${PACKAGES[@]}"
npm install
cargo fetch --manifest-path src-tauri/Cargo.toml
printf '%s\n' "bootstrap complete: npm run tauri dev"
