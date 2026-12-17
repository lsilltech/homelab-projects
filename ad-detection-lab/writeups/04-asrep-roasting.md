# Lab 4: AS-REP Roasting

**Goal:** pull crackable hashes for accounts that don't require Kerberos pre-authentication, and detect it.

## The attack

Accounts flagged "do not require Kerberos pre-authentication" let anyone request a TGT for them without proving they know the password. The AS-REP contains a blob encrypted with the account's key, crackable offline, same idea as Kerberoasting, different ticket.

```
nxc ldap 10.10.10.10 -u jcarter -p 'Winter2026!' --asreproast out.hash
hashcat -m 32200 out.hash wordlist.txt
```

Only `ascott` came back (the one account seeded with pre-auth disabled).

## The RC4-hardening twist (again)

The hash came back as **`$krb5asrep$18$`**, AES256, so the crack needs hashcat mode **32200**, not the RC4 mode 18200 most guides show. Same AES theme as Lab 3: Microsoft's 2026 Kerberos RC4 hardening (CVE-2026-20833), enforced on any fully-patched DC from Server 2016 through 2025, not a Server 2025 default.

A nice detail in the raw event: `Ticket Encryption Type: 0x17`. That field on the 4768 reflects the RC4 session-key etype, not the TGT itself; a modern KDC encrypts the TGT with the krbtgt AES key, and the field reporting RC4 is a known logging quirk. The crackable AS-REP enc-part was separately AES256 (`$krb5asrep$18$`), and only that user-key part matters to the attacker.

## The detection

A successful `4768` with **pre-auth type 0** only happens for accounts with pre-auth disabled. Key on that, not the cipher, so it holds for RC4 or AES:

```xml
<rule id="100430" level="12">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4768$</field>
  <field name="win.eventdata.preAuthType">^0$</field>
  <field name="win.eventdata.status">^0x0$</field>
  <field name="win.eventdata.targetUserName" negate="yes" type="pcre2">\$$</field>
  <description>AS-REP Roasting - TGT for pre-auth-disabled account $(win.eventdata.targetUserName)</description>
</rule>
```

Fired at level 12 on the first roast, naming `ascott`. The `60103` anchor from Lab 3 carried over and it worked first try.

## Remediation

This one's the simplest, the vulnerability is a single checkbox:

- **Don't set `DoesNotRequirePreAuth`.** There's almost never a legitimate reason. Audit for it: `Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`, a healthy domain returns nothing.
- If one genuinely needs it (legacy app), treat it like a service account: long random password, AES-only.
- Detection holds regardless of cipher because it keys on the pre-auth flag.

After this lab I cleared the flag on `ascott` and re-ran BloodHound (Lab 5), which then showed zero AS-REP-roastable users, a clean example of using BloodHound to **validate a remediation**.
