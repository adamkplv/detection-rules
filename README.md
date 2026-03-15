# 🛡️ Detection Rule Library

A curated collection of [Sigma](https://sigmahq.io/) detection rules for identifying suspicious behavior across Windows, Linux, and macOS environments. Rules cover the most common attacker techniques mapped to [MITRE ATT&CK](https://attack.mitre.org/).

---

## 📁 Repository Structure

```
detection-rules/
├── rules/
│   ├── authentication/          # Login failures, privilege escalation
│   │   ├── ssh_brute_force.yml
│   │   ├── excessive_failed_logins.yml
│   │   └── suspicious_privilege_escalation.yml
│   ├── network/                 # Scanning, recon, suspicious traffic
│   │   └── port_scan_patterns.yml
│   ├── process/                 # LOLBins, shell spawning, code execution
│   │   └── suspicious_process_execution.yml
│   └── persistence/             # Registry, cron, LaunchAgents, startup files
│       └── suspicious_persistence.yml
├── tests/
│   └── sample_logs/             # Sample log data for validating rules
│       ├── sample_auth.log
│       └── sample_windows_events.json
└── README.md
```

---

## 📋 Rule Index

### Authentication

| Rule | Platform | Severity | ATT&CK |
|---|---|---|---|
| [SSH Brute Force Attempt](rules/authentication/ssh_brute_force.yml) | Linux | Medium | T1110.001 |
| [Excessive Failed Logins](rules/authentication/excessive_failed_logins.yml) | Windows / Linux | Medium | T1110 |
| [Suspicious Privilege Escalation](rules/authentication/suspicious_privilege_escalation.yml) | Windows / Linux | High | T1548, T1134 |

### Network

| Rule | Platform | Severity | ATT&CK |
|---|---|---|---|
| [Port Scan Patterns](rules/network/port_scan_patterns.yml) | Firewall / Linux / Windows | Medium / High | T1046 |

### Process

| Rule | Platform | Severity | ATT&CK |
|---|---|---|---|
| [Suspicious Process Execution (LOLBins)](rules/process/suspicious_process_execution.yml) | Windows / Linux | High | T1218, T1059, T1105 |

### Persistence

| Rule | Platform | Severity | ATT&CK |
|---|---|---|---|
| [Suspicious Persistence Mechanisms](rules/persistence/suspicious_persistence.yml) | Windows / Linux / macOS | Medium | T1547, T1053, T1037, T1546 |

---

## 🚀 Using These Rules

Sigma is a platform-agnostic rule format. Convert rules to your target platform using [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```bash
# Install sigma-cli
pip install sigma-cli

# Install your backend (e.g., Splunk, Elastic, Chronicle)
sigma plugin install splunk
sigma plugin install elasticsearch

# Convert a single rule
sigma convert -t splunk rules/authentication/ssh_brute_force.yml

# Convert all rules in a directory
sigma convert -t elasticsearch rules/authentication/

# Convert with a specific pipeline (e.g., Windows Sysmon)
sigma convert -t splunk -p sysmon rules/process/suspicious_process_execution.yml
```

### Supported Backends

| Platform | Backend Flag | Notes |
|---|---|---|
| Splunk | `-t splunk` | SPL output |
| Elastic / OpenSearch | `-t elasticsearch` | Lucene / EQL |
| Microsoft Sentinel | `-t microsoft365defender` | KQL |
| Chronicle (Google) | `-t chronicle` | YARA-L |
| QRadar | `-t qradar` | AQL |
| Raw grep (quick test) | `-t grep` | For CLI testing |

---

## 🔬 Testing Rules

Sample log files are provided in `tests/sample_logs/` to validate rule logic.

### Quick CLI test with grep (no SIEM needed)
```bash
# Test SSH brute force rule against sample auth log
grep -E "(Failed password|Invalid user|Failed publickey|authentication failure)" \
  tests/sample_logs/sample_auth.log | awk '{print $11}' | sort | uniq -c | sort -rn

# Check for GTFOBin sudo abuse
grep "COMMAND=.*\(python\|bash\|vim\|perl\|find\|awk\)" \
  tests/sample_logs/sample_auth.log

# Check for group modification
grep "added to group \(sudo\|wheel\|docker\|disk\|admin\)" \
  tests/sample_logs/sample_auth.log
```

### With sigma-cli
```bash
# Convert to grep format and test directly
sigma convert -t grep rules/authentication/ssh_brute_force.yml | bash -s < tests/sample_logs/sample_auth.log
```

---

## 📐 Rule Format & Conventions

All rules follow the [Sigma specification](https://sigmahq.io/docs/basics/rules.html). Key fields used in this library:

| Field | Description |
|---|---|
| `id` | Unique UUID for the rule |
| `status` | `stable` \| `experimental` \| `test` |
| `level` | `informational` → `low` → `medium` → `high` → `critical` |
| `tags` | MITRE ATT&CK technique IDs (e.g. `attack.t1110.001`) |
| `logsource` | Defines the log type and platform |
| `detection` | The matching logic (selections + conditions) |
| `falsepositives` | Known benign triggers to tune against |

**Severity guidance used in this library:**

| Level | Meaning |
|---|---|
| `medium` | Suspicious, investigate — common in noisy environments |
| `high` | Strong indicator of compromise — investigate immediately |
| `critical` | Reserved for confirmed malicious behavior with no false positive path |

---

## 🔧 Tuning Tips

1. **Start with `medium` rules** in detect-only / alert mode to establish your baseline
2. **Build allowlists** for known scanner IPs, service accounts, and admin tools before enabling blocking
3. **Correlate rules** — an SSH brute force + a subsequent successful login from the same IP is a much stronger signal than either alone
4. **Threshold tuning** — all count-based rules (`count(...) > N`) have notes sections explaining what to adjust for your environment
5. **Enrich with context** — pair alerts with asset inventory to prioritize (e.g., a port scan against a domain controller is more critical than one against a dev VM)

---

## 🗺️ MITRE ATT&CK Coverage

```
Credential Access    ████████░░  T1110 (Brute Force variants)
Privilege Escalation ████████░░  T1548, T1134
Discovery            ██████░░░░  T1046 (Network Service Discovery)
Execution            ████████░░  T1218, T1059, T1105
Persistence          ██████████  T1547, T1053, T1037, T1546
Defense Evasion      ██████░░░░  T1218 (LOLBins)
```

---

## 🤝 Contributing

1. Fork the repo
2. Add your rule under the appropriate `rules/<category>/` directory
3. Follow the existing format — include `id`, `tags`, `falsepositives`, and a `# Notes` section
4. Add at least one sample log entry to `tests/sample_logs/` that exercises the rule
5. Submit a pull request with a brief description of what the rule detects

---

## 📚 References

- [Sigma HQ](https://sigmahq.io/) — official Sigma documentation and rule repository
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli) — rule conversion tool
- [MITRE ATT&CK](https://attack.mitre.org/) — adversary technique framework
- [LOLBAS Project](https://lolbas-project.github.io/) — Windows LOL binaries
- [GTFOBins](https://gtfobins.github.io/) — Linux privilege escalation via system binaries
- [Uncoder.IO](https://uncoder.io/) — web-based Sigma rule converter (no install needed)

---

## ⚖️ License

MIT — free to use, adapt, and contribute back.
