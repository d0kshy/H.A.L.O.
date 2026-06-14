# H.A.L.O. (Hybrid Analytics & Log Observer)
![Python](https://img.shields.io/badge/Python-3.x-blue?style=flat&logo=python)
![Pandas](https://img.shields.io/badge/Lib-Pandas-150458?style=flat&logo=pandas)
![Regex](https://img.shields.io/badge/Core-Regex-orange?style=flat)
![Security](https://img.shields.io/badge/Security-Threat%20Hunting-red)

An enterprise-grade, Python-based log triage utility designed to help SOC Analysts quickly identify both known threats and hidden anomalies in server logs by combining signature-based detection with statistical behavioral modeling.

## Features
1. **Hybrid Detection Engine:** Simultaneously scans for known malicious signatures and unknown behavioral anomalies to minimize alert fatigue.
2. **Statistical Anomaly Detection:** Groups traffic by IP and minute, utilizing a 3-Standard Deviation (3-Sigma) baseline to flag volumetric network spikes (e.g., DoS or Brute-Force attacks).
3. **Data Loss Prevention (DLP):** Implements strict regex rule sets to detect internal policy violations, sensitive file access (e.g., `/etc/shadow`), and data exfiltration patterns.
4. **Audit-Ready Reporting:** Automatically compiles findings and outputs structured, SIEM-ingestible JSON reports categorized by MITRE ATT&CK framework IDs.

## Technologies
* **Python 3**
* **Pandas** (for data manipulation, time-series resampling, and mathematical modeling)
* **Regex** (for precise pattern matching and signature detection)
* **JSON Library** (for structured data output and reporting)



## How It Works (Architecture)
H.A.L.O. operates using a dual-engine architecture to ensure comprehensive coverage:
* **Engine 1 (Signature-Based):** Iterates through server logs against a predefined dictionary of Regex rules. When a match occurs, it utilizes an alert-prioritization logic (via `break` statements) to prevent overlapping signatures and alert duplication.
* **Engine 2 (Behavioral Analytics):** Extracts all IP addresses and timestamps, converting them into a Pandas DataFrame. It resamples the data into 1-minute time buckets, calculates the mathematical mean and standard deviation, and flags any IP exceeding the $Threshold = \mu + 3\sigma$.

## Detection Coverage (MITRE ATT&CK Mapped)
H.A.L.O. currently ships with built-in detection rules mapped to the following MITRE ATT&CK techniques:
* **T1068 (Privilege Escalation):** Detection of known privilege escalation scripts (e.g., `linpeas`) and reverse shell executions.
* **T1048 (Data Exfiltration):** Monitoring for unauthorized `curl`/`wget` uploads or POST requests.
* **T1070 (Defense Evasion):** Flagging log clearing (`history -c`) and timestomping (`touch -t`).
* **T1003 (Credential Access):** Monitoring unauthorized access to sensitive files (`/etc/shadow`, `.ssh/id_rsa`).
* **T1110 (Brute Force):** Statistical identification of volumetric credential stuffing or DoS behavior.



## Installation

1. Clone the repository to your local machine:
```bash
git clone [https://github.com/d0kshy/HALO.git](https://github.com/d0kshy/HALO.git)
cd HALO
```

2. Install the required data science dependencies:

```bash
pip install pandas
```