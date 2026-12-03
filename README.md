# TorOnion Desktop (Ubuntu)

Decentralized, Zero-Knowledge, Peer-to-Peer (P2P) Anonymous Messenger for Ubuntu Linux, built with **Python + PySide6 (Qt6)** and designed for **100% protocol and security parity** with the Android `TorOnion` (`com.sakarya.toronion`) application.

## Core Architecture & Android Parity

| Layer | Android (`mobile/toronion`) | Ubuntu (`ubuntu/toronion_desktop`) |
| :--- | :--- | :--- |
| **Tor Daemon** | Embedded `libtor.so` (`SocksPort auto`, `ControlPort auto`, `CookieAuthentication 1`) | Private managed `tor` subprocess (`~/.local/share/toronion/tor/torrc`, no root needed) |
| **Control Port** | `CookieAuthentication`, `TAKEOWNERSHIP`, `GETINFO net/listeners/socks`, `ADD_ONION NEW:ED25519-V3` | Pure-Python Tor Control Protocol client (`toronion/tor/control.py`), same sequence & race-free `SETEVENTS` |
| **P2P Transport** | Loopback `127.0.0.1:0` TCP ServerSocket mapped to Onion virtual port `80`; SOCKS5 `createUnresolved` (`ATYP=0x03`) | Loopback `127.0.0.1:0` TCP listener mapped to virtual port `80`; RFC 1928 SOCKS5 `ATYP=0x03` (zero DNS leaks, clearnet rejected) |
| **Wire Format** | UTF-8 newline-delimited (`\n`) TCP stream | Exact match: UTF-8 newline-delimited (`\n`) TCP stream |
| **KDF** | Argon2id (`32768 KiB`, `t=3`, `p=1`, `256-bit`, `16-byte` salt) | Argon2id (`32768 KiB`, `t=3`, `p=1`, `256-bit`, `16-byte` salt) via `argon2-cffi` |
| **Local Vault** | Room + SQLCipher AES-256 (`onion_vault.db`), RAM key zeroing on lock | SQLCipher AES-256 (`onion_vault.db`) via `sqlcipher3`, RAM `bytearray` zeroing on lock |
| **Async Delivery** | Planned Month 3 | Built-in **Store-and-Forward `PENDING` queue** with Exponential Backoff (`15s → 30s → 1m → 3m → 10m → 30m`) |

---

## Quick Setup on Ubuntu (22.04 / 24.04)

```bash
cd ubuntu/toronion_desktop
chmod +x install_ubuntu.sh run.sh
./install_ubuntu.sh
./run.sh
```

> **Note:** The app spawns its own private `tor` process with an isolated `torrc` and `DataDirectory` inside `~/.local/share/toronion/tor`. You do **not** need `sudo` to run the app, and it will not conflict with any system Tor service.

---

## Testing Android ↔ Ubuntu Live Messaging

1. Launch **TorOnion Desktop** on Ubuntu, create/unlock your SQLCipher vault, and wait for the Tor pill to turn **● Tor Ready (100%)**.
2. Click **ID** in the top-left bar (or copy from the right-side Diagnostics Drawer) to get your 56-character `.onion` address.
3. Launch **TorOnion** on Android, unlock its vault, and start Tor until **READY (100%)**.
4. **Ubuntu → Android:** Click **+ New** on Ubuntu, paste the Android `.onion` address, and send a message. It will arrive directly on the Android device over a 6-hop Tor v3 Rendezvous circuit on virtual port `80`.
5. **Android → Ubuntu:** Paste the Ubuntu `.onion` address into Android's P2P target box and send a message. It will appear immediately in TorOnion Desktop's **Incoming (Tor Peer)** thread.
6. **Self-Ping Test:** Click **Self-Ping Test** in the top bar to test a full Tor v3 round-trip to your own `.onion` address.
7. **Offline Store-and-Forward Test:** Stop Tor on Android, send a message from Ubuntu (it stays `🕒 Pending` in `onion_vault.db`), restart Tor on Android, and watch Ubuntu automatically deliver it (or click **Retry Now**).

---

## Keyboard & Terminal Shortcuts

| Shortcut | Scope | Action |
| :--- | :--- | :--- |
| **`Ctrl+C`** | Terminal | Gracefully stops Tor daemon (`SIGNAL SHUTDOWN`), locks SQLCipher vault, zeroes RAM key, and exits cleanly |
| **`Ctrl+Q`** | App | Quit cleanly (stops Tor & wipes RAM key) |
| **`Ctrl+,`** | App | Open **Appearance & View Panel** (4 color themes, custom accent/bubble colors, font size slider, compact bubbles, panel toggles) |
| **`Ctrl++` / `Ctrl+-` / `Ctrl+0`** | App | Increase / decrease / reset font size live (`10px–20px`) |
| **`Ctrl+D`** | App | Toggle Tor v3 & Security Diagnostics Drawer |
| **`Ctrl+B`** | App | Toggle Contacts Sidebar (Focus Mode) |
| **`Ctrl+N`** | App | New Tor v3 `.onion` Chat |
| **`Ctrl+F`** | App | Focus Contact Search |
| **`Ctrl+I`** | App | Show & Copy My Tor v3 `.onion` Identity |
| **`Ctrl+L`** | App | Lock Vault & Wipe RAM Key immediately |

---

## Forensic Verification (SQLCipher AES-256)

To verify that `~/.local/share/toronion/onion_vault.db` is genuinely encrypted at rest (just like the Android Month 2 forensic check):

```bash
head -c 32 ~/.local/share/toronion/onion_vault.db | xxd
# Should output random ciphertext bytes — NO "SQLite format 3" header!

sqlite3 ~/.local/share/toronion/onion_vault.db "SELECT * FROM sqlite_master;"
# Should fail with: Error: in prepare, file is not a database (26)
```

---

## Running Unit Tests

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```
