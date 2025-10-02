# simple_ids.py

import argparse
import json
import time
import re
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime, timedelta

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PORT_WORD_RE = re.compile(r"\bport[:=]?\s*(\d{1,5})\b")
PORT_COLON_RE = re.compile(r":(\d{2,5})\b")

def load_rules(path="rules_example.json"):
    defaults = {
        "failed_login": {"window_seconds": 300, "threshold": 5},
        "port_scan": {"window_seconds": 60, "distinct_port_threshold": 10},
        "cooldown_seconds": 30,
        "keywords": {"failed": ["failed", "failure", "invalid", "denied"]},
        "whitelist": {"ips": []}
    }
    p = Path(path)
    if not p.exists():
        return defaults
    try:
        cfg = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return defaults
    merged = {}
    merged["failed_login"] = {**defaults["failed_login"], **cfg.get("failed_login", {})}
    merged["port_scan"] = {**defaults["port_scan"], **cfg.get("port_scan", {})}
    merged["cooldown_seconds"] = cfg.get("cooldown_seconds", defaults["cooldown_seconds"])
    merged["keywords"] = {**defaults["keywords"], **cfg.get("keywords", {})}
    merged["whitelist"] = {**defaults["whitelist"], **cfg.get("whitelist", {})}
    return merged

def extract_ip(line):
    m = IP_RE.search(line)
    return m.group(0) if m else None

def extract_port(line):
    m = PORT_WORD_RE.search(line) or PORT_COLON_RE.search(line)
    return int(m.group(1)) if m else None

def is_failed(line, keywords):
    low = line.lower()
    return any(k in low for k in keywords)

def follow(path, from_start=False, interval=0.5):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        if not from_start:
            f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(interval)
                continue
            yield line.rstrip("\n")

class FailedLoginDetector:
    def __init__(self, window_s, threshold):
        self.window = window_s
        self.threshold = threshold
        self.events = defaultdict(deque)

    def add(self, ip, now):
        dq = self.events[ip]
        dq.append(now)
        cutoff = now - timedelta(seconds=self.window)
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq) >= self.threshold, len(dq)

class PortScanDetector:
    def __init__(self, window_s, threshold):
        self.window = window_s
        self.threshold = threshold
        self.events = defaultdict(deque)

    def add(self, ip, port, now):
        dq = self.events[ip]
        dq.append((now, port))
        cutoff = now - timedelta(seconds=self.window)
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        distinct = {p for (_t, p) in dq}
        return len(distinct) >= self.threshold, len(distinct)

class AlertManager:
    def __init__(self, cooldown_s):
        self.cooldown = cooldown_s
        self.last = {}

    def allow(self, rule, ip, now):
        key = (rule, ip)
        last = self.last.get(key)
        if not last or (now - last).total_seconds() >= self.cooldown:
            self.last[key] = now
            return True
        return False

def run(args):
    cfg = load_rules(args.rules) if args.rules else load_rules()
    failed_kw = cfg["keywords"].get("failed", [])
    whitelist = set(cfg["whitelist"].get("ips", []))

    failed_detector = FailedLoginDetector(cfg["failed_login"]["window_seconds"], cfg["failed_login"]["threshold"])
    pscan_detector = PortScanDetector(cfg["port_scan"]["window_seconds"], cfg["port_scan"]["distinct_port_threshold"])
    alerts = AlertManager(cfg.get("cooldown_seconds", 30))

    print(f"[*] Watching {args.logfile} (from_start={args.from_start})")
    for line in follow(args.logfile, from_start=args.from_start, interval=args.poll):
        now = datetime.utcnow()
        ip = extract_ip(line)
        if not ip:
            continue
        if ip in whitelist:
            continue

        if is_failed(line, failed_kw):
            trig, count = failed_detector.add(ip, now)
            if trig and alerts.allow("failed", ip, now):
                print(f"[ALERT] Brute-force? {ip} -> {count} failed in last {cfg['failed_login']['window_seconds']}s")

        port = extract_port(line)
        if port is not None:
            trig, distinct = pscan_detector.add(ip, port, now)
            if trig and alerts.allow("pscan", ip, now):
                print(f"[ALERT] Port scan? {ip} -> {distinct} distinct ports in last {cfg['port_scan']['window_seconds']}s")

def parse_args():
    p = argparse.ArgumentParser(description="Simple IDS (intermediate) with JSON rules")
    p.add_argument("logfile", help="path to log file (e.g., sample_logs/sample_access.log)")
    p.add_argument("--from-start", action="store_true", help="read file from beginning")
    p.add_argument("--poll", type=float, default=0.5, help="tail sleep interval seconds")
    p.add_argument("--rules", type=str, default="rules_example.json", help="json rules file path")
    return p.parse_args()

if __name__ == "__main__":
    args = parse_args()
    try:
        run(args)
    except KeyboardInterrupt:
        print("\nStopped by user.")
