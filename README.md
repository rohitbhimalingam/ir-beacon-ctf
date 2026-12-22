# Sysadmin Beacon — 0x1337 Challenge

A write-up and automated solver for the **0x1337** multi-stage forensics and reverse-engineering challenge.

| Field | Details |
| :--- | :--- |
| **Category** | Forensics / Reverse Engineering / Steganography |
| **Flag** | `0x1337{pl5_g3t_4_5y54dm1n}` |
| **Artifacts** | Obfuscated PowerShell loader, `loot.zip` (`beacon_capture.pcap`, `cam_backup.png`, `rtr-config.txt`) |
| **Solver** | `solve.py` (Python 3 standard library only) |

---

## Overview

The challenge is split into two distinct stages:

1. **Stage 1 — Peeling the Loader:** Decompress and reverse-engineer a Base64/gzip-wrapped PowerShell downloader to recover the hidden endpoint path and the request authentication scheme needed to pull the staged archive (`loot.zip`).
2. **Stage 2 — Artifact Forensics:** Extract three sequential flag fragments hidden inside `loot.zip` across network traffic (DNS), image steganography (RGB LSB), and a network device configuration (Cisco Type-7 password).

---

## Stage 1: Peeling the PowerShell Script

The initial artifact is an obfuscated PowerShell script encoded as a **Base64-wrapped gzip stream**.

### Unpacking & Reverse-Engineering Steps
1. **Base64 Decode & Decompress:** Decode the Base64 string into raw bytes and decompress it with `gzip` to expose the underlying PowerShell downloader.
2. **Endpoint Deobfuscation:** The script stores the target request path as a byte array obfuscated with a single-byte XOR key of `0x5A`. XORing each byte with `0x5A` recovers the endpoint:
   ```text
   /beacon
