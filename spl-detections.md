# Splunk (SPL) Detections

All detections run against `index=main sourcetype=linux_audit` (Linux auditd logs
shipped from the endpoint via the Splunk Universal Forwarder).

---

## 1. T1003.008 — OS Credential Dumping (read /etc/shadow)

**Baseline detection**

```spl
index=main sourcetype=linux_audit "cred_access"
| rex "comm=\"(?<process>[^\"]+)\""
| rex "exe=\"(?<exe>[^\"]+)\""
| table _time host process exe
```

**Tuned detection** — excludes the legitimate authentication stack that also reads
/etc/shadow (sudo, cron, PAM helpers). This removes the false positives and isolates
the malicious read.

```spl
index=main sourcetype=linux_audit "cred_access"
| rex "comm=\"(?<process>[^\"]+)\""
| rex "exe=\"(?<exe>[^\"]+)\""
| rex " uid=(?<uid>\d+)"
| search NOT process IN (sudo, unix_chkpwd, cron, sshd, login, passwd)
| table _time host process exe uid
```

Result: baseline returns 7 events (mostly legitimate auth); tuned returns 1 (the `cat`
of /etc/shadow). See `screenshots/02` and `screenshots/03`.

---

## 2. T1136.001 — Create Account: Local Account (useradd)

```spl
index=main sourcetype=linux_audit "account_mod"
| rex "comm=\"(?<process>[^\"]+)\""
| rex "exe=\"(?<exe>[^\"]+)\""
| table _time host process exe
```

Look for `process=useradd` writing to /etc/passwd. See `screenshots/04`.

---

## 3. T1053.003 — Scheduled Task/Job: Cron (write to /etc/crontab)

```spl
index=main sourcetype=linux_audit "persistence"
| rex "comm=\"(?<process>[^\"]+)\""
| rex "exe=\"(?<exe>[^\"]+)\""
| table _time host process exe
```

Look for the process that wrote to /etc/crontab. See `screenshots/05`.
