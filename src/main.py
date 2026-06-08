import re
import json
import pandas as pd
from collections import defaultdict
from datetime import datetime

# Colors
COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[38;5;208m",
    "MEDIUM": "\033[93m",
    "INFO": "\033[94m",
    "SUCCESS": "\033[92m",
    "RESET": "\033[0m"
}

# Signatures
DETECTION_RULES = [
    {"pattern": r"(curl|wget).*(upload|post|\-F)", "severity": "CRITICAL",
     "category": "Data Exfiltration (DLP)", "mitre_id": "T1048"},
    {"pattern": r"(linpeas\.sh|rootbash|/dev/tcp/)", "severity": "CRITICAL",
     "category": "Privilege Escalation / C2", "mitre_id": "T1068"},
    {"pattern": r"(history -c|touch -t |rm -f /tmp/)", "severity": "HIGH",
     "category": "Defense Evasion", "mitre_id": "T1070"},
    {"pattern": r"cat .*(/etc/shadow|\.ssh/id_rsa|config\.php|db_dump\.sql)",
     "severity": "MEDIUM", "category": "Insider Risk", "mitre_id": "T1003"}
]


def run_behavioral_analytics(ip_timeline):
    print(
        f"\n{COLORS['INFO']}[*] Launching Behavioral Analytics Engine...{COLORS['RESET']}")

    if not ip_timeline:
        return []

    df = pd.DataFrame(ip_timeline)
    df.set_index('timestamp', inplace=True)

    anomalies_detected = []

    for ip, group in df.groupby('ip'):
        activity_per_min = group.resample('1min').size()
        mean_requests = activity_per_min.mean()
        std_dev = activity_per_min.std()
        if pd.notna(std_dev) and std_dev > 0:
            threshold = mean_requests + (3 * std_dev)
            spikes = activity_per_min[activity_per_min > threshold]

            for spike_time, count in spikes.items():
                alert = f"{COLORS['CRITICAL']}[STATISTICAL ANOMALY] IP {ip} generated {count} logs at {spike_time.strftime('%H:%M')} (Threshold: {threshold:.1f}){COLORS['RESET']}"
                print(alert)
                anomalies_detected.append({
                    "ip": ip,
                    "spike_time": spike_time.isoformat(),
                    "event_count": int(count),
                    "threshold": round(threshold, 2),
                    "category": "Behavioral Anomaly (Volume Spike)"
                })

    return anomalies_detected


def analyze_logs(log_file_path):
    audit_trail = []
    ip_timeline = []

    print(
        f"{COLORS['INFO']}[*] Initializing Triage Engine...{COLORS['RESET']}")

    with open(log_file_path, 'r') as file:
        for line_num, line in enumerate(file, 1):

            ip_match = re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', line)
            ts_match = re.search(
                r'^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}', line)

            if ip_match and ts_match:

                raw_ts = f"2026 {ts_match.group(0)}"
                parsed_ts = pd.to_datetime(raw_ts, format="%Y %b %d %H:%M:%S")
                ip_timeline.append(
                    {"timestamp": parsed_ts, "ip": ip_match.group(0)})

            for rule in DETECTION_RULES:
                if re.search(rule["pattern"], line, re.IGNORECASE):
                    color = COLORS.get(rule["severity"], COLORS["RESET"])
                    print(
                        f"{color}[{rule['severity']}] {rule['category']} detected at line {line_num}{COLORS['RESET']}")
                    audit_trail.append(
                        {"line": line_num, "rule": rule["category"], "log": line.strip()})

    behavioral_alerts = run_behavioral_analytics(ip_timeline)

    # JSON Report
    final_report = {"signatures": audit_trail,
                    "behavioral_anomalies": behavioral_alerts}
    with open("audit_report.json", 'w') as json_file:
        json.dump(final_report, json_file, indent=4)

    print(
        f"\n{COLORS['SUCCESS']}[+] Triage Complete. JSON report generated.{COLORS['RESET']}")


if __name__ == "__main__":
    log_file = "./sample_log/auth.log"
    analyze_logs(log_file)
