#!/bin/bash
# =============================================================================
# htb-recon.sh — Automated Recon Script for HackTheBox / Pentesting
# Author: Philip Dietzel | github.com/bowligth
# Usage: ./htb-recon.sh <IP> <machinename>
# Example: ./htb-recon.sh 10.129.227.109 altered
# =============================================================================

set -euo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'
YELLOW='\033[1;33m'; PURPLE='\033[0;35m'; NC='\033[0m'; BOLD='\033[1m'

# ── Banner ────────────────────────────────────────────────────────────────────
banner() {
cat << 'EOF'
  _     _   _                                    
 | |__ | |_| |__        _ __ ___  ___ ___  _ __  
 | '_ \| __| '_ \ _____| '__/ _ \/ __/ _ \| '_ \ 
 | | | | |_| |_) |_____| | |  __/ (_| (_) | | | |
 |_| |_|\__|_.__/      |_|  \___|\___\___/|_| |_|
                                         by pdietzel
EOF
echo ""
}

# ── Helpers ───────────────────────────────────────────────────────────────────
info()    { echo -e "${CYAN}[*]${NC} $1"; }
success() { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
section() { echo -e "\n${PURPLE}${BOLD}══ $1 ══${NC}"; }
check_tool() {
    if ! command -v "$1" &>/dev/null; then
        warn "$1 not found — skipping"
        return 1
    fi
    return 0
}

# ── Args ──────────────────────────────────────────────────────────────────────
if [[ $# -lt 2 ]]; then
    echo -e "Usage: $0 <IP> <machinename>"
    echo -e "Example: $0 10.129.227.109 altered"
    exit 1
fi

IP="$1"
NAME="$2"
OUTDIR="$HOME/htb/${NAME}/recon"
DOMAIN="${NAME}.htb"
START=$(date +%s)

# ── Setup ─────────────────────────────────────────────────────────────────────
banner
mkdir -p "$OUTDIR"
info "Target   : ${IP} (${DOMAIN})"
info "Output   : ${OUTDIR}"
info "Started  : $(date '+%Y-%m-%d %H:%M:%S')"

# /etc/hosts check
if ! grep -q "$IP" /etc/hosts 2>/dev/null; then
    warn "${IP} not in /etc/hosts"
    warn "Run: echo '${IP} ${DOMAIN}' | sudo tee -a /etc/hosts"
fi

# ── 1. Nmap — Quick TCP ───────────────────────────────────────────────────────
section "NMAP — Quick Scan"
if check_tool nmap; then
    info "Running quick TCP scan (all ports, min-rate 5000)..."
    nmap -p- --min-rate 5000 -oN "$OUTDIR/nmap_quick.txt" "$IP" 2>/dev/null
    OPEN_PORTS=$(grep "^[0-9]" "$OUTDIR/nmap_quick.txt" | grep "open" | cut -d'/' -f1 | tr '\n' ',' | sed 's/,$//')
    success "Open ports: ${OPEN_PORTS}"

    # ── 2. Nmap — Deep Scan on open ports
    section "NMAP — Service + Script Scan"
    info "Running deep scan on ports: ${OPEN_PORTS}"
    nmap -sC -sV -p "$OPEN_PORTS" -oN "$OUTDIR/nmap_deep.txt" "$IP" 2>/dev/null
    success "Saved → nmap_deep.txt"
else
    warn "nmap not found — skipping port scan"
    OPEN_PORTS=""
fi

# ── 3. DNS Zone Transfer ──────────────────────────────────────────────────────
section "DNS — Zone Transfer"
if check_tool dig; then
    info "Attempting zone transfer on ${DOMAIN}..."
    ZONE=$(dig axfr @"$IP" "$DOMAIN" 2>/dev/null)
    echo "$ZONE" > "$OUTDIR/dns_zonetransfer.txt"
    if echo "$ZONE" | grep -q "XFR size"; then
        success "Zone transfer SUCCESS — saved → dns_zonetransfer.txt"
        echo "$ZONE" | grep -E "^[a-zA-Z]" | grep -v "^;" 
    else
        info "Zone transfer failed or not available"
    fi
else
    warn "dig not found — skipping DNS zone transfer"
fi

# ── 4. WhatWeb ────────────────────────────────────────────────────────────────
section "WHATWEB — Tech Detection"
if check_tool whatweb; then
    for PORT in 80 443 8080 8443 8000; do
        if echo "$OPEN_PORTS" | grep -q "$PORT"; then
            PROTO="http"; [[ "$PORT" == "443" || "$PORT" == "8443" ]] && PROTO="https"
            info "Scanning ${PROTO}://${IP}:${PORT}..."
            whatweb -a 3 "${PROTO}://${IP}:${PORT}" 2>/dev/null | tee "$OUTDIR/whatweb_${PORT}.txt"
            success "Saved → whatweb_${PORT}.txt"
        fi
    done
else
    warn "whatweb not found — skipping tech detection"
fi

# ── 5. Directory Bruteforce ───────────────────────────────────────────────────
section "FFUF — Directory Bruteforce"
WORDLIST=""
for WL in \
    /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
    /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt \
    /usr/share/wordlists/dirb/common.txt; do
    if [[ -f "$WL" ]]; then
        WORDLIST="$WL"
        break
    fi
done

if [[ -z "$WORDLIST" ]]; then
    warn "No wordlist found — skipping directory bruteforce"
    warn "Install seclists: sudo apt install seclists"
elif check_tool ffuf; then
    for PORT in 80 443 8080 8443 8000; do
        if echo "$OPEN_PORTS" | grep -q "$PORT"; then
            PROTO="http"; [[ "$PORT" == "443" || "$PORT" == "8443" ]] && PROTO="https"
            info "Fuzzing ${PROTO}://${DOMAIN}:${PORT}/FUZZ..."
            ffuf -u "${PROTO}://${DOMAIN}:${PORT}/FUZZ" \
                 -w "$WORDLIST" \
                 -mc 200,201,204,301,302,307,401,403 \
                 -o "$OUTDIR/ffuf_dirs_${PORT}.json" \
                 -of json \
                 -t 50 \
                 -s 2>/dev/null \
            | tee "$OUTDIR/ffuf_dirs_${PORT}.txt"
            success "Saved → ffuf_dirs_${PORT}.txt"
        fi
    done
elif check_tool gobuster; then
    for PORT in 80 443 8080 8443 8000; do
        if echo "$OPEN_PORTS" | grep -q "$PORT"; then
            PROTO="http"; [[ "$PORT" == "443" || "$PORT" == "8443" ]] && PROTO="https"
            info "Busting ${PROTO}://${DOMAIN}:${PORT}..."
            gobuster dir \
                -u "${PROTO}://${DOMAIN}:${PORT}" \
                -w "$WORDLIST" \
                -o "$OUTDIR/gobuster_${PORT}.txt" \
                -t 50 -q 2>/dev/null
            success "Saved → gobuster_${PORT}.txt"
        fi
    done
else
    warn "Neither ffuf nor gobuster found — skipping directory bruteforce"
fi

# ── 6. VHost Fuzzing ─────────────────────────────────────────────────────────
section "FFUF — VHost / Subdomain Fuzzing"
VHOST_WL=""
for WL in \
    /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
    /usr/share/seclists/Discovery/DNS/namelist.txt; do
    if [[ -f "$WL" ]]; then
        VHOST_WL="$WL"
        break
    fi
done

if [[ -z "$VHOST_WL" ]]; then
    warn "No VHost wordlist found — skipping"
elif check_tool ffuf; then
    if echo "$OPEN_PORTS" | grep -qE "80|443|8080"; then
        info "Fuzzing virtual hosts on ${DOMAIN}..."
        # Get baseline response size
        BASELINE=$(curl -s -o /dev/null -w "%{size_download}" "http://${IP}/" 2>/dev/null || echo "0")
        ffuf -u "http://${IP}/" \
             -H "Host: FUZZ.${DOMAIN}" \
             -w "$VHOST_WL" \
             -fs "$BASELINE" \
             -o "$OUTDIR/ffuf_vhosts.json" \
             -of json \
             -t 50 -s 2>/dev/null \
        | tee "$OUTDIR/ffuf_vhosts.txt"
        success "Saved → ffuf_vhosts.txt"
    fi
else
    warn "ffuf not found — skipping VHost fuzzing"
fi

# ── 7. Summary ────────────────────────────────────────────────────────────────
END=$(date +%s)
ELAPSED=$(( END - START ))
MINS=$(( ELAPSED / 60 ))
SECS=$(( ELAPSED % 60 ))

section "SUMMARY"
echo -e "${BOLD}Target      :${NC} ${IP} (${DOMAIN})"
echo -e "${BOLD}Output dir  :${NC} ${OUTDIR}"
echo -e "${BOLD}Open ports  :${NC} ${OPEN_PORTS:-unknown}"
echo -e "${BOLD}Time elapsed:${NC} ${MINS}m ${SECS}s"
echo ""
echo -e "${BOLD}Files generated:${NC}"
ls -lh "$OUTDIR" | awk 'NR>1 {printf "  %-40s %s\n", $NF, $5}'
echo ""
success "Recon complete. Happy hacking! 🎯"
