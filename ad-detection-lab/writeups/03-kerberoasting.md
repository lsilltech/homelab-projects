# Lab 3: Kerberoasting

**Goal:** request service tickets for accounts with SPNs, crack them offline, and detect it on a modern DC.

## The attack

Any domain user can request a TGS for any SPN. The ticket is encrypted with the service account's password hash, so it can be cracked offline.

```
nxc ldap 10.10.10.10 -u jcarter -p 'Winter2026!' --kerberoasting out.hash
hashcat -m 19700 out.hash wordlist.txt
```

The weak service account (`svc_sql`, password `Password123!`) cracked instantly. A second SPN account, `svc_backup_svc`, is a **honeytoken** with a long random password, it exists only to be a trap.

## The RC4-hardening twist

The cracked hash came back as **`$krb5tgs$18$`**, AES256, not RC4 (`$23$`). The DC issues AES service tickets because of Microsoft's 2026 Kerberos RC4 hardening (CVE-2026-20833), whose enforcement applies to any fully-patched DC from Server 2016 through 2025, not Server 2025 specifically. This matters a lot for detection:

- The classic Kerberoast detection alerts on an **RC4 downgrade** (`ticketEncryptionType 0x17`), because attackers historically forced RC4 for faster cracking.
- On a default modern roast there is no RC4, so that rule never fires.

Cipher-based detection is weak here. The real detections are behavioral: a canary SPN, or volume (one principal pulling many SPNs).

## The detection

Two rules. The RC4 rule is kept for legacy/forced-RC4 cases (and correctly stays silent on the AES roast). The honeytoken rule is the one that matters:

```xml
<rule id="100420" level="12">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
  <field name="win.eventdata.serviceName" negate="yes" type="pcre2">\$$|^krbtgt$</field>
  <description>RC4 Kerberoasting - TGS requested with RC4 for $(win.eventdata.serviceName)</description>
</rule>

<rule id="100421" level="13">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.serviceName">^svc_backup_svc$</field>
  <description>Honeytoken Kerberoast - TGS requested for canary SPN account svc_backup_svc</description>
</rule>
```

`100421` fired at level 13 on the roast.

## The debug that taught the most

The rules wouldn't fire for a long time. The root cause was the **rule anchor**, and it turned into a six-round investigation worth summarizing because it applies to every Kerberos/DS-access rule in this lab:

1. Confirmed the DC logs the roast 4769s.
2. Confirmed via `logall_json` archives that the event reaches Wazuh with correct fields (`serviceName`, `eventID 4769`, decoder `windows_eventchannel`).
3. So the event arrives and the fields are right, but the rule doesn't fire. That's a **rule-tree traversal** problem.
4. A successful 4769 does **not** match the built-in logon-success rule `60106` (confirmed: zero 4769s indexed under it). It rides up to `60103`, the generic `AUDIT_SUCCESS` grouper (`severityValue = AUDIT_SUCCESS`, level 0), and terminates there because no child of 60106/60103 claims a 4769 success.
5. Wazuh walks only the first matching branch, so a rule anchored on the wrong parent is never evaluated.
6. Fix: anchor on `if_sid 60103`. Every rule in Labs 3-5 uses this.

## Remediation

- **Password length is the real defense.** The weak password cracked instantly; a 25+ character random password makes the AES hash impractical to crack.
- Use **gMSA/dMSA** for service accounts (auto-rotated 120+ char passwords nobody knows). dMSA is the Server 2025 option for migrating a legacy account in place.
- Audit and trim unnecessary SPNs.
- Detect with honeytokens and volume correlation, not cipher.
