# Sysadmin Beacon — 0x1337 Challenge

A write-up and automated solver for the **0x1337** multi-stage forensics and reverse-engineering challenge.

| Field | Details |
| :--- | :--- |
| **Category** | Forensics / Reverse Engineering / Steganography |
| **Flag** | `0x1337{pl5_g3t_4_5y54dm1n}` |
| **Solver** | `solve.py` (Python 3 standard library only) |

---

## Solution Overview

The challenge consists of two stages:
1. **Stage 1 (Loader Analysis):** Unpack an obfuscated PowerShell downloader to recover the beacon endpoint and authentication header logic, then fetch the staged archive (`loot.zip`).
2. **Stage 2 (Artifact Forensics):** Extract three flag fragments hidden across a packet capture, a PNG image, and a Cisco router configuration inside `loot.zip`.

---

## Stage 1: Peeling the PowerShell Script

The attached PowerShell artifact is a **Base64-encoded gzip** payload. Decompressing it reveals a downloader with two key mechanisms:

* **Endpoint Obfuscation:** Each byte of the target path is XORed with `0x5A`, which decodes to:
  ```text
  /beacon
