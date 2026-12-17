# Active Directory Detection Lab

Building and *detecting* the full Active Directory attack chain on a modern domain controller.

This is a blue-team project built on a red-team exercise. For each classic AD attack I run the attack from Kali, look at exactly what it produces (or doesn't) in Windows telemetry, and then write a Wazuh detection rule for the part that actually matters. The interesting lessons are almost never "run tool, get alert", they're in the gaps: the attacks stock logging misses, the detections that break on a modern DC, and the rule-engine quirks that make a correct-looking rule silently never fire.

## Why this exists

Most AD attack content stops at "I got Domain Admin." That's the easy half. The hard and more useful half, especially for a SOC role, is: *would anyone have seen it?* This lab answers that for each technique with a working detection, the telemetry that backs it, and an honest note on what still slips through.

Everything runs on a fully-patched **Windows Server 2025** DC, which matters: several textbook detections quietly fail on a modern, patched DC, and those failures are some of the best lessons in the project.

## Environment

| Host | Role | IP |
|------|------|-----|
| DC01 | Domain controller (`lab.local`, Server 2025) | 10.10.10.10 |
| WS01 | Domain-joined workstation (Windows 11) | 10.10.10.20 |
| Wazuh manager | SIEM, rule engine, alerting | 10.10.10.5 |
| Kali | Attacker workstation | 10.10.10.50 |

Telemetry: Windows Security auditing (advanced audit policy GPO) plus Sysmon (olafhartong sysmon-modular), shipped to Wazuh via the eventchannel. The attacker VLAN can only reach the AD VLAN for the attack; everything is segmented at the firewall.

*(All identifiers sanitized: real domain, IPs, and hostnames replaced with `lab.local` / `10.10.10.x`. Passwords shown are intentionally weak lab throwaways on an isolated network, kept because the weakness is the point.)*

## The labs

| # | Attack | Key event(s) | Detection rule | MITRE |
|---|--------|--------------|----------------|-------|
| 1 | Kerberos user enumeration | 4768 status `0x6` | 100400 / 100401 (correlation) | T1087.002 / T1589 |
| 2 | Password spraying | 4625, 92652 (NTLM success) | 100410 (success-after-spray) | T1110.003 |
| 3 | Kerberoasting | 4769 (TGS request) | 100420 (RC4), 100421 (honeytoken) | T1558.003 |
| 4 | AS-REP roasting | 4768 pre-auth type `0` | 100430 | T1558.004 |
| 5 | BloodHound / AD recon | 4662 (directory read) | 100440 (honey-object canary) | T1087.002 |
| 6 | [DCSync](writeups/06-dcsync.md) | 4662 (replication-rights GUIDs) | 100450 (non-machine-account replication) | T1003.006 |
| 7 | [Golden Ticket](writeups/07-golden-ticket.md) | 4769 (DES-CBC-MD5 in advertised etypes) | 100460 (impacket etype fingerprint) | T1558.001 |

Custom rules live in [`rules/local_rules.xml`](rules/local_rules.xml). Full per-lab writeups are in [`writeups/`](writeups/).

## The lessons that actually stuck

- **Microsoft's 2026 Kerberos RC4 hardening forces AES, and that breaks classic Kerberoast/AS-REP detection.** Its enforcement (CVE-2026-20833) applies to any fully-patched DC from Server 2016 through 2025, not just Server 2025. Tickets come back as AES256 (`$...$18$`), not RC4 (`$...$23$`), so the standard "alert on RC4 downgrade" rule never fires on a default roast. The detection has to key on *behavior* (a canary SPN, request volume), not the cipher. (Labs 3 and 4.)
- **A correct Wazuh rule can silently never fire if it's anchored wrong.** A successful `4769`/`4768`/`4662` does not match the built-in logon-success rule (60106); it rides up to `60103`, the generic AUDIT_SUCCESS grouper, and terminates there. Wazuh only walks the first matching branch, so custom rules hung off the wrong parent are dead on arrival. Anchoring on `60103` fixed every Kerberos/DS-access rule in this lab. (Lab 3 was a six-round debug to find this.)
- **AD reconnaissance is nearly invisible to stock logging.** A full BloodHound collection, every user, group, ACL, and the path to Domain Admins, generated *two* benign "remote logon" events. LDAP reads aren't audited by default, and the collection rides the legitimate authenticated channel. The practical detection is deception: a honey object that nothing should ever read. (Lab 5.)
- **Modern DC hardening breaks naive tooling, for free.** Enforced LDAP signing on Server 2025 rejected unsigned/simple binds, which broke the BloodHound collectors until LDAPS was stood up (signed Kerberos LDAP queries still worked). That's a real, no-cost defensive win worth knowing exists.
- **Server 2025's SMB auth rate limiter degrades spraying automatically** (~2s delay per failed auth) while the DC still logs every failure, so the defender keeps full visibility while the attacker's feedback gets worse. (Lab 2.)

## How detection was validated

Each rule was proven end to end: run the attack, confirm the raw event reached Wazuh (via `logall_json` archives), confirm the custom rule fired at the expected level in the dashboard, and for the high-value rules, confirm the email alert landed. The honey-object canary (rule 100440) is wired to a dedicated immediate email so any directory read of the decoy is impossible to miss.
