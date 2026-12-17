# Lab 7 — Golden Ticket (Forged Kerberos TGT)

**MITRE ATT&CK:** T1558.001 — Steal or Forge Kerberos Tickets: Golden Ticket
**Wazuh rule:** `100460` (level 12)
**Telemetry:** Windows Security 4769 (Kerberos Service Ticket Operations)

---

## Summary

A Golden Ticket is a Kerberos TGT forged offline using the domain's **krbtgt**
key (stolen here via the Lab 6 DCSync). Because every TGT is signed and
encrypted with the krbtgt key, anyone holding that key can mint a valid TGT for
any user, with any group membership, without ever authenticating. It is the
payoff of a full domain compromise: persistent, password-independent Domain
Admin.

This lab is as much about **modern defenses** as about the attack. On a
fully-patched 2026 DC the "classic" Golden Ticket fails three times before it
works, and each failure is a hardening control worth being able to name. The
detection half makes the honest point that you cannot catch the forged ticket
itself, so you catch the attacker's tooling instead.

---

## Attack

### Ingredients (from Lab 6)

- krbtgt NT hash **and** AES256 key (from the DCSync dump).
- Domain SID: `Get-ADDomain | Select DomainSID` → `S-1-5-21-REDACTED`.
- A target principal. On a modern DC this matters (see below).

### The error ladder (each rung is a current hardening control)

**Attempt 1 — RC4 (classic Mimikatz-style):**

```bash
impacket-ticketer -nthash <KRBTGT_NT_HASH> -domain-sid S-1-5-21-REDACTED -domain lab.local mlopez
# -> KDC_ERR_ETYPE_NOSUPP (KDC has no support for encryption type)
```

RC4 is disabled on a fully-patched 2026 DC. This comes from Microsoft's 2026
Kerberos RC4 hardening (CVE-2026-20833), whose enforcement phase applies to any
patched Server 2016 through 2025 DC — it is a patch-level behavior, not a Server
2025-specific one. The classic RC4 Golden Ticket doesn't even function; the DC
refuses the encryption type.

**Attempt 2 — AES256, wrong RID:**

```bash
impacket-ticketer -aesKey <KRBTGT_AES256_KEY> -domain-sid S-1-5-21-REDACTED -domain lab.local mlopez
# -> KDC_ERR_TGT_REVOKED (TGT has been revoked)
```

The DC decrypted the ticket fine (AES key is correct) but **rejected it at PAC
validation**. ticketer's default `-user-id` is 500 (Administrator's RID), so the
ticket claimed `mlopez` as the client name but RID 500 in the PAC. Under
**PAC_REQUESTOR enforcement** (the CVE-2021-42287 hardening line, on by default
on a patched DC), the DC checks that the PAC's RID resolves to an account whose
name matches the client name. `mlopez` ≠ RID 500 → revoked. You can no longer
forge a "low-priv name with a Domain Admin RID."

**Attempt 3 — AES256, matching identity (works):**

```bash
impacket-ticketer -aesKey <KRBTGT_AES256_KEY> -extra-pac -domain-sid S-1-5-21-REDACTED -domain lab.local Administrator
export KRB5CCNAME=/tmp/Administrator.ccache
impacket-smbclient -k -no-pass lab.local/Administrator@dc01.lab.local
```

Forging for **Administrator** (whose RID *is* 500) satisfies PAC_REQUESTOR, and
`-extra-pac` adds the extended PAC buffers the modern KDC expects. Listing `C$`
(admin-only) confirms Domain Admin on the DC, with no password ever used.

> Inspect the ticket with `impacket-describeTicket /tmp/Administrator.ccache`.
> Note the ~10-year lifetime (ticketer's default), a classic Golden Ticket tell.

---

## Detection

### The hard truth

Forging the TGT generates **no 4768** (no AS exchange happened). From the DC's
logs, the TGT never existed. The textbook Golden Ticket signature is therefore an
*absence* ("a 4769 with no preceding 4768"), which a signature SIEM can't rule on
cleanly. And because you were forced onto AES, the ticket's use looks
cryptographically identical to legitimate traffic (encryption type `0x12`).

### What you can actually catch: the tooling

Compare two 4769 events for the same account, `Administrator`:

| Field | Legit (admin console) | Attack (impacket) |
|-------|----------------------|-------------------|
| Client Address | `::1` | `::ffff:10.10.10.50` |
| Advertised etypes | AES256, AES128, RC4, RC4-EXP, RC4-OLD-EXP | RC4, **16 (DES3)**, **DES-CBC-MD5**, AES256 |
| Account Available Keys | N/A | N/A (identical, not a tell) |

A real Windows client never advertises **DES-CBC-MD5** or DES3. That list is
impacket's hardcoded Kerberos etype set showing through. This fingerprints the
*toolkit* (ticketer, secretsdump, wmiexec, smbclient), not just this one ticket.

### Rule

```xml
<rule id="100460" level="12">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.clientAdvertizedEncryptionTypes" type="pcre2">DES-CBC-MD5</field>
  <field name="win.eventdata.targetUserName" negate="yes" type="pcre2">\$@</field>
  <description>Non-Windows Kerberos client (impacket-style etype set incl. DES) requested service ticket for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress) - forged-ticket / credential-theft tooling</description>
  <mitre><id>T1558</id></mitre>
  <group>ad_lab,credential_access,attack_detection,</group>
</rule>
```

`\$@` negates machine accounts (`DC01$@...`). Anchored on `60103` like every
other audit-success rule in this repo. Validate and reload:

```bash
/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
```

---

## Key findings

1. **A fully-patched 2026 DC fights the classic attack at every layer.** RC4
   deprecation (`ETYPE_NOSUPP`, from the 2026 RC4 hardening CVE-2026-20833 —
   any patched 2016+ DC, not Server 2025 alone) forces AES; PAC_REQUESTOR
   enforcement (`TGT_REVOKED`) binds the PAC RID to the username. You forge a
   genuinely privileged account or match `-user-id` to the target's real RID,
   you can't invent a mismatched identity.
2. **The ticket is invisible; the tool is not.** AES usage blends in and there's
   no 4768, but impacket advertises a non-Windows etype set (DES-CBC-MD5 + DES3)
   that gives it away. Detect the stack, not the ticket.
3. **Verify before you assert.** The `Account Available Keys: N/A` field looked
   like a tell until a side-by-side with a legit event showed it was identical.
   Comparison beats assumption.
4. **A patient attacker evades rule 100460.** Rubeus on a domain-joined Windows
   host advertises Windows-normal etypes. This rule catches impacket/Linux
   tooling, not all Golden Tickets, which is exactly why the real controls are
   upstream.

---

## Remediation

- **The only true fix is rotating krbtgt twice** (two resets with replication in
  between). Until then, any forged ticket stays valid indefinitely. Removing the
  user or changing their password does nothing, the ticket isn't tied to them.
- **Catch the theft upstream.** The Lab 6 DCSync rule (`100450`) fired when the
  krbtgt key was stolen. That alert is your real chance to intervene before a
  Golden Ticket ever exists.
- **Keep rule 100460** as a tripwire for impacket-based activity, and in a real
  environment pair it with alerting on privileged accounts authenticating from
  unexpected source hosts.
