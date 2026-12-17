# Lab 5: BloodHound Attack Paths + Honey-Object Detection

**Goal:** map the domain's attack paths from a single cracked credential, then detect the reconnaissance, which turns out to be the hardest detection in the whole series.

## Getting BloodHound to run (the LDAPS detour)

Collecting from Kali failed at first, and the failure is a genuine Server 2025 hardening lesson:

- **LDAP signing is enforced** by default, which rejects unsigned/simple binds, not all LDAP. The signed SASL (Kerberos) LDAP queries in Labs 3-4 (`nxc ldap --kerberoasting` / `--asreproast`) worked fine on 389. The BloodHound collectors (`bloodhound.py`, `nxc --bloodhound`) were refused and fell back to LDAPS (636).
- The DC had **no LDAPS listener** (no AD CS, no certificate), so that fallback got connection-reset. Only the BloodHound collectors hit this wall.

That's a free defensive win worth noting: enforced LDAP signing plus no LDAPS blocks a whole class of naive recon tooling. To continue the lab I enabled LDAPS with a self-signed cert. The non-obvious part: on a DC without AD CS, the **NTDS\Personal service store** is the reliable route, not the only option. A DC can serve LDAPS from `LocalMachine\My` if the cert has the Server Auth EKU, the DC's FQDN, its private key, and chains to a trusted root; my self-signed cert failed that trust-chain check, so the `LocalMachine\My` auto-pickup didn't work, and the `renewServerCertificate` rootDSE op failed too (the renew needs a sealed connection, blocked by the very signing being worked around). Importing into the NTDS service store via MMC did it, confirmed with `openssl s_client -connect 10.10.10.10:636`.

## The attack path

From a cracked low-priv user, BloodHound collected the whole directory and I planted a realistic ACL misconfiguration to give it something to find:

- Added an admin account to Domain Admins.
- Granted the low-priv user `GenericAll` over that admin's object.

BloodHound then drew: **low-priv user →(GenericAll)→ admin →(MemberOf)→ Domain Admins**. The attack: with GenericAll you reset the admin's password (or drop Shadow Credentials to avoid changing it), log in, and inherit Domain Admin. No exploit, just permissions being abused, which is the entire BloodHound mindset.

## The detection problem

Here's the lesson that makes this lab matter. A full BloodHound collection, every user, group, ACL, and the path to Domain Admins, generated **two** Wazuh events: a pair of benign "remote logon" alerts. Nothing said "the directory was enumerated." LDAP reads aren't audited by default, and the collection rides the legitimate, authenticated, now-encrypted LDAPS channel. **AD recon is nearly invisible to stock logging.**

So detection takes more than default auditing:
1. **Honey objects (deception)**, the practical answer, built below.
2. **LDAP query logging + volume analytics**, works but noisy and off by default.
3. **Endpoint detection**, richest signal, but only when the collector runs on a Windows host. Running from Linux leaves no endpoint footprint, which is exactly why attackers prefer it.

## The honey-object canary

A decoy object with a Read-property audit SACL. Because any enumeration tool reads **every** object to be thorough, they all read the decoy, and that read generates a `4662` (Directory Service Access).

```xml
<rule id="100440" level="13">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4662$</field>
  <field name="win.eventdata.objectName" type="pcre2">REPLACE-WITH-YOUR-HONEY-OBJECT-GUID</field>
  <field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">\$$|^SYSTEM$</field>
  <description>Honey object read - canary accessed by $(win.eventdata.subjectUserName), possible AD enumeration</description>
</rule>
```

The rule keys on the object's **GUID** (4662 only carries the GUID, not the name) and negates machine accounts and SYSTEM so routine directory maintenance doesn't trip it. Fired at level 13 on every collection, naming the attacker's user, and wired to a dedicated immediate email alert.

## Why this is the payoff

The canary catches **any** tool that enumerates the directory, BloodHound, nxc, ldapsearch, PowerView, because they all read every object. One high-signal rule took the detection from "recon is invisible" to "any enumeration of the domain pages me." That's the deception pattern real SOCs deploy, and it's the right answer precisely because the obvious detections (log the reads, watch the volume) are so weak by default.
