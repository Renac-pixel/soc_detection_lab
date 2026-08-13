# SOC Detection Lab — Threat Simulation & Countermeasure Engineering

A home security-operations lab demonstrating the full detection lifecycle:
**instrument an endpoint → simulate real attacker behavior → detect it → tune out
false positives → recommend countermeasures.**

Built with Splunk Enterprise, the Linux audit daemon (auditd), and the
[MITRE ATT&CK](https://attack.mitre.org/) framework. Three attacker techniques were
simulated on a Linux endpoint, and a behavior-based detection was written for each.

> **Why this repo exists:** it shows hands-on detection engineering — not just running
> a query, but building instrumentation, separating malicious behavior from legitimate
> look-alikes, and mapping findings to security controls (NIST SP 800-53).

---

## Architecture

The lab separates the **victim/endpoint** from the **monitoring/SOC** tier, mirroring a
real enterprise where telemetry is collected off-host so an attacker can't simply delete
the local evidence.

```
┌─────────────────────────────┐         TCP 9997          ┌────────────────────────────┐
│  Linux endpoint (ARM64)     │  ───────────────────────► │  Splunk Enterprise (SOC)   │
│  • auditd (5 detection rules)│   Universal Forwarder     │  • indexes linux_audit     │
│  • simulated attacker actions│                           │  • SPL detections          │
└─────────────────────────────┘                           └────────────────────────────┘
```

**Detection approach: behavior-based, not signature-based.** Each auditd rule carries a
`key` describing the behavior it watches (`cred_access`, `account_mod`, `persistence`),
so detections catch the *technique* regardless of which specific tool performs it.

---

## Attacks simulated & detected

| ATT&CK ID | Technique | Simulated action | Detection key |
|---|---|---|---|
| [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | OS Credential Dumping: /etc/passwd & /etc/shadow | Read the password-hash file (`cat /etc/shadow`) | `cred_access` |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Create a rogue login account (`useradd`) | `account_mod` |
| [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Scheduled Task/Job: Cron | Write a malicious job to `/etc/crontab` | `persistence` |

Detection rules: [`detections/auditd-attack.rules`](detections/auditd-attack.rules) ·
SPL queries: [`detections/spl-detections.md`](detections/spl-detections.md)

---

## Analyst findings (beyond "it fired")

**1. Tuning a noisy detection (false positives).** The credential-access detection
initially returned **7 events — mostly legitimate `sudo` and `cron`**, because Linux
authentication reads `/etc/shadow` via PAM to verify passwords. Excluding the known-good
auth stack isolated the single malicious read. Separating malicious behavior from
legitimate look-alikes is the core of detection engineering and directly reduces analyst
alert fatigue.

| Before tuning (7 events) | After tuning (1 event) |
|---|---|
| ![noisy](screenshots/02-cred-access-noisy-7events.png) | ![tuned](screenshots/03-cred-access-tuned-1event.png) |

**2. Missing login attribution (control gap).** Every event showed `auid=4294967295`
(the "unset" value) — the endpoint was not recording *which human* initiated each action.
In an investigation this breaks accountability: you can see that root read the shadow
file, but not which account escalated to root. **Fix:** enforce login-UID tracking
(`pam_loginuid`).

---

## Recommended countermeasures

- **Credential access:** deploy the tuned detection as a scheduled alert; enforce least
  privilege so only a few accounts can read credential stores.
- **Rogue accounts:** alert on account creation outside the approved provisioning
  workflow; centralize identity so local account creation is itself an anomaly.
- **Cron persistence:** baseline legitimate jobs and alert on any deviation; restrict
  write access to cron directories.
- **Program-level:** ship logs off-host in real time; enforce
  `pam_loginuid` for attribution and set audit rules immutable (`auditctl -e 2`) so an
  attacker who gains root can't disable logging; convert each validated detection into a
  scheduled Splunk alert with a severity and runbook.

Full write-up (with embedded evidence):
[`docs/countermeasure-report.pdf`](docs/countermeasure-report.pdf)

---

## Framework alignment (NIST SP 800-53)

This lab exercises control families **AU** (Audit & Accountability), **AC-2** (Account
Management), **AC-6** (Least Privilege), and **SI** (System & Information Integrity),
connecting hands-on detection engineering to a governance and risk-framework foundation.

---

## Reproduce it

1. **Endpoint:** install auditd, deploy [`detections/auditd-attack.rules`](detections/auditd-attack.rules)
   to `/etc/audit/rules.d/`, then `sudo augenrules --load && sudo systemctl restart auditd`.
2. **Log shipping:** install the Splunk Universal Forwarder; point it at the Splunk
   server (`add forward-server <splunk-host>:9997`) and monitor `/var/log/audit/audit.log`
   with sourcetype `linux_audit`.
3. **SOC:** on Splunk Enterprise, enable a receiving port (9997).
4. **Run & detect:** execute each simulated action, then run its query from
   [`detections/spl-detections.md`](detections/spl-detections.md).
5. **Clean up:** `sudo userdel -r hacker` and remove the test line from `/etc/crontab`.

> Lab built on a disposable training VM using default lab credentials. No production
> systems or real secrets are involved.

---

## Repo layout

```
soc-detection-lab/
├── README.md
├── detections/
│   ├── auditd-attack.rules      # endpoint instrumentation
│   └── spl-detections.md        # Splunk SPL queries (baseline + tuned)
├── docs/
│   └── countermeasure-report.pdf
└── screenshots/                 # captured detection evidence
```
