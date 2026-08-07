# wazuh-active-response-recon
Custom Wazuh correlation rule for automated response to web reconnaissance, mapped to MITRE ATT&amp;CK T1595.002
# Wazuh Active Response — Web Reconnaissance

Custom correlation rule for Wazuh that detects repeated web reconnaissance from a single source and triggers an automated firewall block. Mapped to MITRE ATT&CK T1595.002 (Active Scanning: Vulnerability Scanning).

## The Problem

The default Wazuh Active Response was configured but never fired. The `active-responses.log` stayed empty for days, despite constant scanner activity against the web server.

Investigation showed the Active Response was bound to rule `31151`, which requires 14 HTTP 400 errors from the same IP within 90 seconds. Real-world scanners against this environment generate 403 and 404 responses — not the burst of 400s that rule 31151 expects. The trigger was pointed at a pattern that never occurred.

## The Diagnosis

Working by elimination:

- Confirmed the `firewall-drop` script existed and was executable.
- Confirmed the manager was running the configuration.
- Searched the alerts log: rule 31151 had **never** fired.
- Analysed which rules the real attackers actually triggered — rule `31333` (ModSecurity blocked query, T1083) was firing consistently against reconnaissance attempts.

Root cause: the response was tied to the wrong rule for this environment.

## The Solution

A custom correlation rule (ID 100300) that counts real reconnaissance events (rule 31333) from the same source IP, and triggers the firewall block when a genuine scanning pattern appears:

```xml
<group name="local,web,attack,">
  <rule id="100300" level="10" frequency="5" timeframe="120">
    <if_matched_sid>31333</if_matched_sid>
    <same_source_ip />
    <description>Repeated web reconnaissance from same IP - automatic block candidate</description>
    <mitre>
      <id>T1595.002</id>
    </mitre>
    <group>web_scan,recon,attack,</group>
  </rule>
</group>
```

Logic: if rule 31333 fires **5 times** from the **same IP** within **120 seconds**, rule 100300 triggers (level 10) and the Active Response blocks the IP for 600 seconds.

The thresholds are deliberately conservative — a single blocked request never triggers a ban, only a sustained scanning pattern does. This avoids false positives while still catching real scanners.

## The Result

Validated live in a controlled test. A simulated scanner (documentation IP `203.0.113.10`) sent repeated requests to a sensitive path. ModSecurity blocked each with 403, rule 31333 fired, rule 100300 correlated the pattern, and the firewall block executed — adding the IP to the drop list.

The configured timeout is 600 seconds; in the live validation, the block was automatically removed on the next verification cycle (~601s).

Full cycle confirmed: **detect → correlate → respond → auto-release.**

## Security Note

All IP addresses, ports, usernames, and infrastructure identifiers in this repository have been replaced with documentation values (RFC 5737) or omitted, to avoid exposing real infrastructure. This portfolio demonstrates the detection logic and methodology, not any production environment.
