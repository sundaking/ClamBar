<p align="center">
  <img src="assets/icon.png" alt="ClamBar icon" width="128" height="128">
</p>

<h1 align="center">ClamBar</h1>

<p align="center">A lightweight, <strong>on-demand</strong> native macOS menu bar wrapper for <a href="https://www.clamav.net/">ClamAV</a>.</p>

<p align="center">
  <img src="assets/screenshot.png" alt="ClamBar menu" width="320">
</p>

- **Native Swift / AppKit** (`LSUIElement`, no Dock icon, ~25 MB RAM while open, **0 MB** when closed)
- **Strictly on-demand:** never installs or runs `clamd`, `freshclam -d`, or any LaunchDaemon
- **Works with MacPorts & Homebrew:** auto-detects `clamscan` and `freshclam` in `/opt/local/bin`, `/opt/homebrew/bin`, and `/usr/local/bin`
- **Privacy-first VirusTotal check:** hashes a selected file locally (`shasum -a 256`) and opens its VirusTotal lookup page without uploading the file

## Features

- **Scan File or Folder…** and one-click **Scan `~/Downloads`**
- Live scan progress in the menu bar without menu flicker, plus **Cancel Scan**
- **Update Signatures** (`freshclam`) with a native macOS administrator password prompt
- Displays installed ClamAV signature DB version & date
- **View Last Report / Log…** (`~/Library/Logs/clambar.log`)
- macOS notifications when scans complete or detect threats
- Single-instance lock (`flock`)

## Prerequisites

Install ClamAV via **MacPorts** or **Homebrew**, and download signatures once:

### MacPorts
```sh
sudo port install clamav
sudo cp /opt/local/etc/freshclam.conf.sample /opt/local/etc/freshclam.conf
sudo sed -i '' 's/^Example/#Example/' /opt/local/etc/freshclam.conf
sudo freshclam
```

### Homebrew
```sh
brew install clamav
cp "$(brew --prefix)/etc/clamav/freshclam.conf.sample" "$(brew --prefix)/etc/clamav/freshclam.conf"
sed -i '' 's/^Example/#Example/' "$(brew --prefix)/etc/clamav/freshclam.conf"
freshclam
```

## Install

### Option 1: Download from Releases
1. Download `ClamBar-universal.zip` from the [Releases](https://github.com/sundaking/ClamBar/releases) page (works on both Apple Silicon and Intel Macs, macOS 12+).
2. Unzip and drag `ClamBar.app` to `/Applications/`.
3. Because release builds are ad-hoc signed (not notarized with a paid Apple Developer ID), clear Gatekeeper quarantine once:
   ```sh
   xattr -cr /Applications/ClamBar.app
   ```

### Option 2: Build from source
Requires Xcode Command Line Tools (`xcode-select --install`):

```sh
git clone https://github.com/sundaking/ClamBar.git
cd ClamBar
./build.sh
open -a ClamBar
```

## Related menu bar apps

- **[GDriveBar](https://github.com/sundaking/GDriveBar)** — lightweight native macOS menu bar wrapper for mounting Google Drive via `rclone` + FUSE-T
- **[TunnelBar](https://github.com/sundaking/TunnelBar)** — lightweight native macOS menu bar manager for persistent SSH port-forwarding tunnels from `~/.ssh/config`
- **[PortBar](https://github.com/sundaking/PortBar)** — zero-dependency native macOS menu bar monitor and process killer for local listening TCP dev ports

## License

[MIT](LICENSE)
