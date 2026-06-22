# htb-recon

![](https://img.shields.io/badge/Shell-Bash-green)
![](https://img.shields.io/badge/Platform-Linux-blue)
![](https://img.shields.io/badge/Purpose-Pentesting%20%2F%20CTF-red)

Automated recon script for HackTheBox and penetration testing engagements. Chains `nmap`, `ffuf`/`gobuster`, `whatweb`, and DNS zone transfer into a single command — structured output per machine.

---

## What it does

| Step | Tool | Output |
|---|---|---|
| Quick TCP scan (all ports) | nmap | `nmap_quick.txt` |
| Deep service + script scan | nmap | `nmap_deep.txt` |
| DNS zone transfer attempt | dig | `dns_zonetransfer.txt` |
| Tech stack detection | whatweb | `whatweb_<port>.txt` |
| Directory bruteforce | ffuf / gobuster | `ffuf_dirs_<port>.txt` |
| VHost / subdomain fuzzing | ffuf | `ffuf_vhosts.txt` |

All output is saved to `~/htb/<machinename>/recon/`.

---

## Usage

```bash
chmod +x htb-recon.sh
./htb-recon.sh <IP> <machinename>
```

```bash
# Example
./htb-recon.sh 10.129.227.109 altered
```

Output will be saved to `~/htb/altered/recon/`.

---

## Requirements

```bash
# Required
sudo apt install nmap dnsutils whatweb

# Recommended (one of these)
sudo apt install ffuf
# or
sudo apt install gobuster

# Wordlists
sudo apt install seclists
```

The script gracefully skips any tool that isn't installed and warns you.

---

## Output structure

```
~/htb/altered/recon/
  nmap_quick.txt          ← all open ports
  nmap_deep.txt           ← service versions + default scripts
  dns_zonetransfer.txt    ← AXFR attempt result
  whatweb_80.txt          ← tech stack on port 80
  ffuf_dirs_80.txt        ← directory bruteforce results
  ffuf_dirs_80.json       ← machine-readable ffuf output
  ffuf_vhosts.txt         ← virtual host fuzzing results
```

---

## Real-world usage

This script was used during the recon phase of several HackTheBox machines documented in [htb-writeups](https://github.com/bowligth/htb-writeups):

- **Trick** — DNS zone transfer revealed `preprod-payroll.trick.htb`; VHost fuzzing found `preprod-marketing.trick.htb`
- **Editorial** — Port 80 identified nginx + Laravel; directory scan surfaced `/upload` endpoint
- **Altered** — Quick scan confirmed ports 22/80; deep scan fingerprinted nginx version

---

## Author

**Philip Dietzel** — Security Researcher 🇨🇭  
[philipdietzel.ch](https://philipdietzel.ch) · [htb-writeups](https://github.com/bowligth/htb-writeups)
