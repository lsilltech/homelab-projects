# Lab 1: Kerberos User Enumeration

**Goal:** figure out valid usernames in `lab.local` with no prior access, then detect it.

## The attack

From Kali, `kerbrute userenum` throws a wordlist of candidate names at the DC's Kerberos service (port 88). The KDC's response to an AS-REQ tells you whether an account exists before any password is tried.

```
kerbrute userenum -d lab.local --dc 10.10.10.10 names.txt
```

Valid users came back confirmed in milliseconds; invalid ones were rejected.

## What it looks like in the logs

This was the first surprise. Enumeration against **valid** users is nearly silent:

- A valid account returns `KDC_ERR_PREAUTH_REQUIRED`, which Windows treats as normal and does **not** flag.
- Only the **nonexistent** names produced an audit failure: event **4768** with status **`0x6`** (client principal unknown), which maps to Wazuh's built-in rule 60104 (level 5).
- Zero `4625` events. A detection built only on 4625 logon failures would miss this entirely.

So the detectable artifact isn't the hits, it's the *misses*, and only in bulk.

## The detection

Two rules. The first tags a single unknown-principal request; the second correlates a burst from one source.

```xml
<rule id="100400" level="3">
  <if_sid>60104</if_sid>
  <field name="win.system.eventID">^4768$</field>
  <field name="win.eventdata.status">^0x6$</field>
  <description>Kerberos TGT request for unknown principal (possible user enumeration)</description>
</rule>

<rule id="100401" level="12" frequency="10" timeframe="60" ignore="300">
  <if_matched_sid>100400</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Kerberos user enumeration sweep from $(win.eventdata.ipAddress)</description>
</rule>
```

`100401` fires when 10+ unknown-principal requests come from the same source IP inside 60 seconds. It fired at level 12 naming the attacker IP on the enumeration run.

**Tuning note:** a sliding-window frequency rule can double-fire on one burst; `ignore="300"` suppresses the repeat for 5 minutes.

## Lesson

You can't really *prevent* enumeration, pre-auth-required is normal Kerberos behavior, so detection is the control. And the detection has to be built on the right signal (a volume of unknown-principal 4768s), not the obvious-but-wrong one (4625). A real attacker guessing names generates lots of misses, which is exactly what the correlation rule keys on.
