#!/usr/bin/env python3
"""
ThreatLens Live Log Emitter (T2-C)
==================================
Simulates a realistic, live multi-stage APT attack scenario in front of judges
and SOC analysts. Emits logs in real-time to the ThreatLens webhook endpoint.

Usage:
    python log_emitter.py [--url http://127.0.0.1:8001] [--speed 3] [--fast]
"""
import argparse
import json
import os
import sys
import time
from datetime import datetime
import requests

# ANSI Color codes for clean presentation
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_MAGENTA = "\033[95m"
C_CYAN = "\033[96m"


SCENARIO_EVENTS = [
    # Phase 1: Benign Baseline
    {
        "stage": "Phase 1: Benign Baseline",
        "label": "Normal Login",
        "color": C_GREEN,
        "log": "sshd[1041]: Accepted password for jsmith from 192.168.1.105 port 52344 ssh2",
        "threat": False,
    },
    {
        "stage": "Phase 1: Benign Baseline",
        "label": "Web Access",
        "color": C_GREEN,
        "log": 'nginx: 192.168.1.112 - - "GET /dashboard HTTP/1.1" 200 4523 "-" "Mozilla/5.0"',
        "threat": False,
    },
    {
        "stage": "Phase 1: Benign Baseline",
        "label": "Workstation Logon",
        "color": C_GREEN,
        "log": "EventID=4624 An account was successfully logged on. Account Name: analyst_01 from 192.168.1.50",
        "threat": False,
    },

    # Phase 2: Reconnaissance
    {
        "stage": "Phase 2: Reconnaissance",
        "label": "SYN Port Scan",
        "color": C_CYAN,
        "log": "firewall: 45.133.1.22 DENY IN=eth0 DPT=3389 [SCAN] nmap SYN scan detected across multiple ports",
        "threat": True,
    },
    {
        "stage": "Phase 2: Reconnaissance",
        "label": "Benign Ping",
        "color": C_GREEN,
        "log": "kernel: [1842.12] ICMP Echo Request from 192.168.1.105 to 192.168.1.1",
        "threat": False,
    },

    # Phase 3: Initial Access - Brute Force
    {
        "stage": "Phase 3: Initial Access",
        "label": "SSH Failed (1/4)",
        "color": C_YELLOW,
        "log": "sshd[2210]: Failed password for admin from 45.133.1.22 port 41232 ssh2",
        "threat": True,
    },
    {
        "stage": "Phase 3: Initial Access",
        "label": "SSH Failed (2/4)",
        "color": C_YELLOW,
        "log": "sshd[2212]: Failed password for admin from 45.133.1.22 port 41234 ssh2",
        "threat": True,
    },
    {
        "stage": "Phase 3: Initial Access",
        "label": "SSH Failed (3/4)",
        "color": C_YELLOW,
        "log": "sshd[2214]: Failed password for admin from 45.133.1.22 port 41236 ssh2",
        "threat": True,
    },
    {
        "stage": "Phase 3: Initial Access",
        "label": "SSH Failed (4/4)",
        "color": C_YELLOW,
        "log": "sshd[2216]: Failed password for admin from 45.133.1.22 port 41238 ssh2",
        "threat": True,
    },

    # Phase 4: Initial Access - Successful Breach
    {
        "stage": "Phase 4: Account Compromise",
        "label": "🔴 Successful Login After Brute Force",
        "color": C_RED,
        "log": "sshd[2220]: Accepted password for admin from 45.133.1.22 port 41240 ssh2",
        "threat": True,
    },
    {
        "stage": "Phase 4: Account Compromise",
        "label": "Benign File Read",
        "color": C_GREEN,
        "log": "pam_unix(sshd:session): session opened for user admin by (uid=0)",
        "threat": False,
    },

    # Phase 5: Credential Dumping
    {
        "stage": "Phase 5: Credential Access",
        "label": "LSASS Memory Dump",
        "color": C_RED,
        "log": 'EventID=4688 Process created: "procdump.exe -ma lsass.exe C:\\temp\\lsass.dmp" by User: admin Source: 45.133.1.22',
        "threat": True,
    },

    # Phase 6: Lateral Movement
    {
        "stage": "Phase 6: Lateral Movement",
        "label": "PsExec Remote Execution",
        "color": C_RED,
        "log": 'EventID=4688 Process created: "psexec.exe \\\\dc01.internal -u admin -p Secret123 cmd.exe" Source: 45.133.1.22',
        "threat": True,
    },

    # Phase 7: Persistence
    {
        "stage": "Phase 7: Persistence",
        "label": "Scheduled Task Creation",
        "color": C_MAGENTA,
        "log": 'EventID=4688 Process created: "schtasks.exe /create /tn NetUpdater /tr C:\\temp\\updater.exe /sc onstart" Source: 45.133.1.22',
        "threat": True,
    },

    # Phase 8: Defense Evasion
    {
        "stage": "Phase 8: Defense Evasion",
        "label": "Security Audit Log Cleared",
        "color": C_RED,
        "log": "EventID=1102 The audit log was cleared by User: admin Host: dc01.internal Source: 45.133.1.22",
        "threat": True,
    },

    # Phase 9: Exfiltration
    {
        "stage": "Phase 9: Data Exfiltration",
        "label": "Sensitive Data Upload",
        "color": C_RED,
        "log": "proxy-server squid[823]: 45.133.1.22 POST https://storage.external-cloud.io/upload - curl/7.68.0 send transfer",
        "threat": True,
    },
]


def print_banner():
    print(f"{C_BOLD}{C_CYAN}" + "=" * 70)
    print("       ThreatLens Live Attack Simulator & Log Emitter (v3.0)")
    print("=" * 70 + f"{C_RESET}\n")


def get_jwt_token(base_url, username, password):
    """Authenticate or register a demo operator to obtain a valid JWT."""
    login_url = f"{base_url}/api/v1/auth/login"
    try:
        res = requests.post(login_url, json={"login": username, "password": password}, timeout=5)
        if res.status_code == 200:
            return res.json().get("access_token")
    except Exception:
        pass

    # Try creating the demo user if not existing
    signup_url = f"{base_url}/api/v1/auth/signup"
    try:
        payload = {
            "email": f"{username}@threatlens.local",
            "username": username,
            "password": password,
            "full_name": "Demo Security Operator",
        }
        res = requests.post(signup_url, json=payload, timeout=5)
        if res.status_code == 200:
            return res.json().get("access_token")
    except Exception:
        pass

    return None


def register_demo_asset(base_url, headers):
    """Register the emitter as a monitored asset in ThreatLens (T2-D)."""
    try:
        asset_url = f"{base_url}/api/v1/assets"
        payload = {
            "name": "Live Attack Simulator",
            "asset_type": "server",
            "target": "demo-log-emitter",
            "environment": "Demo",
            "owner": "SOC Team",
        }
        requests.post(asset_url, json=payload, headers=headers, timeout=5)
        print(f"{C_GREEN}✓ Registered Monitored Asset: 'Live Attack Simulator' (demo-log-emitter){C_RESET}\n")
    except Exception as e:
        print(f"{C_YELLOW}! Asset registration note: {e}{C_RESET}\n")


def emit_log(base_url, headers, raw_log, source="demo_emitter"):
    """POST log to the webhook receiver endpoint."""
    webhook_url = f"{base_url}/api/v1/logs/webhook"
    payload = {
        "logs": [raw_log],
        "source": source,
    }
    return requests.post(webhook_url, json=payload, headers=headers, timeout=10)


def trigger_correlation_sweep(base_url, headers):
    """Trigger background correlation engine to escalate campaign and auto-block."""
    try:
        url = f"{base_url}/api/v1/dashboard/correlate"
        res = requests.post(url, headers=headers, timeout=10)
        if res.status_code == 200:
            data = res.json()
            findings = data.get("findings", [])
            print(f"\n{C_BOLD}{C_MAGENTA}[Correlation Engine Sweep Triggered]{C_RESET}")
            for f in findings:
                print(f"  {C_YELLOW}⚡ Finding: {f}{C_RESET}")
    except Exception as e:
        print(f"{C_YELLOW}! Correlation sweep notice: {e}{C_RESET}")


def main():
    parser = argparse.ArgumentParser(description="ThreatLens Live Attack Simulator & Log Emitter")
    parser.add_argument("--url", default="http://127.0.0.1:8001", help="ThreatLens backend base URL")
    parser.add_argument("--speed", type=float, default=2.5, help="Delay in seconds between logs (default: 2.5s)")
    parser.add_argument("--fast", action="store_true", help="Run at high speed (0.8s between logs)")
    parser.add_argument("--user", default="admin", help="Admin/analyst username")
    parser.add_argument("--password", default="Admin1234!", help="Admin/analyst password")
    args = parser.parse_args()

    print_banner()

    delay = 0.8 if args.fast else args.speed
    base_url = args.url.rstrip("/")

    print(f"[*] Target Endpoint: {C_BOLD}{base_url}{C_RESET}")
    print(f"[*] Emission Pace:    {C_BOLD}{delay}s{C_RESET} per log")
    print(f"[*] Attacker Profile: {C_BOLD}{C_RED}APT-45.133.1.22 (Campaign Target: dc01.internal){C_RESET}")

    # Authenticate
    token = get_jwt_token(base_url, args.user, args.password)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if token:
        print(f"{C_GREEN}✓ Authenticated as '{args.user}' (JWT secured){C_RESET}")
    else:
        print(f"{C_YELLOW}! Running without auth token (webhook will receive unauthenticated if open){C_RESET}")

    # Register Monitored Asset (T2-D)
    register_demo_asset(base_url, headers)

    print(f"{C_BOLD}Starting Live Attack Stream. Switch to your ThreatLens Dashboard to watch incidents live!{C_RESET}\n")
    time.sleep(1.5)

    total_events = len(SCENARIO_EVENTS)
    for idx, event in enumerate(SCENARIO_EVENTS, 1):
        now_str = datetime.utcnow().strftime("%H:%M:%S")
        prefix = f"[{idx:02d}/{total_events:02d}] [{now_str}]"
        
        # Color formatted CLI output
        color = event["color"]
        print(f"{prefix} {color}{C_BOLD}[{event['stage']}]{C_RESET} {event['label']}")
        print(f"    {C_BOLD}Log:{C_RESET} {event['log']}")

        try:
            res = emit_log(base_url, headers, event["log"], source="demo_emitter")
            if res.status_code == 200:
                body = res.json()
                incidents = body.get("incidents_created", 0)
                if incidents > 0:
                    print(f"    {C_RED}↳ Webhook Alert: {incidents} Incident Created & Broadcast to Live Dashboard!{C_RESET}")
            elif res.status_code == 429:
                print(f"    {C_YELLOW}↳ Rate limited (SlowAPI guard active). Waiting briefly...{C_RESET}")
                time.sleep(2)
            else:
                print(f"    {C_YELLOW}↳ Status {res.status_code}: {res.text[:80]}{C_RESET}")
        except Exception as exc:
            print(f"    {C_RED}↳ Network error: {exc}{C_RESET}")

        time.sleep(delay)

    # Trigger correlation sweep at the end to demonstrate auto-escalation & auto-blocking
    print(f"\n{C_BOLD}{C_CYAN}Scenario playback complete. Running automated background correlation...{C_RESET}")
    trigger_correlation_sweep(base_url, headers)

    print(f"\n{C_BOLD}{C_GREEN}=======================================================================")
    print("  Live Demo Attack Simulation Complete! Check ThreatLens Dashboard:")
    print("  • Live Incidents: Check Open Cases & Severity Breakdown")
    print("  • Campaign Timeline: Attack Campaign fully formed across 5+ stages")
    print("  • SOAR & Blocklist: Attacker IP 45.133.1.22 evaluated for auto-block")
    print("=======================================================================" + f"{C_RESET}\n")


if __name__ == "__main__":
    main()
