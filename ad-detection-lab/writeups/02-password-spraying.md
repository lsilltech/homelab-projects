# Lab 2: Password Spraying

**Goal:** try one weak password against many accounts (low-and-slow, to avoid lockout), then detect the compromise, not just the noise.

## The attack

One password, every known user:

```
nxc smb 10.10.10.10 -u names.txt -p 'Winter2026!' --continue-on-success
```

Two accounts fell to `Winter2026!`.

## What it looks like in the logs

- Every failed attempt logged a `4625` on the DC. Built-in Wazuh rule **60204** ("Multiple Windows Logon Failures", level 10) already catches the failure volume, no custom rule needed for that half.
- A **successful** remote logon classified as rule **92652** ("Pass the Hash"), because at the log level a remote NTLM success is indistinguishable from PtH. So 92652 on its own is noisy and not very meaningful.

Two Server 2025 behaviors stood out:

- **SMB auth rate limiter is on by default** (`EnableAuthRateLimiter`, ~2000ms delay per failed auth). It made `nxc` report "NETBIOS connection timed out" for most attempts, degrading the attacker's feedback, while the DC still logged all failures. The defender keeps complete visibility; the attacker loses it. The ~2s spacing between 4625s is itself the rate limiter's fingerprint.
- Checking the firewall's blocked-connection log (empty) was what ruled out IPS and pointed to the rate limiter as the cause.

## The detection

The valuable alert is a **success from a source that was just spraying**. That's the compromise. So chain the NTLM success (92652) to the failure-burst rule (60204) from the same IP:

```xml
<rule id="100410" level="12" timeframe="300">
  <if_sid>92652</if_sid>
  <if_matched_sid>60204</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <field name="win.eventdata.targetUserName" negate="yes" type="pcre2">\$$|^ANONYMOUS LOGON$</field>
  <description>Logon success from a source that was just password spraying - $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
</rule>
```

Fired at level 12 naming the cracked user and the attacker IP.

**Gotchas fixed:** first version anchored on 60106 (generic logon success) and never fired, because the NTLM success lives under the more specific 92652. First successful fire also threw a false positive on `nxc`'s ANONYMOUS LOGON null session, tuned out with the negate field.

## Lesson

Let the stock rules do the easy part (failure volume) and build the custom rule for the part that carries meaning (success *in the context of* a spray). An alert on "login succeeded" is noise; an alert on "login succeeded from an IP that just failed against 13 accounts" is an incident.
