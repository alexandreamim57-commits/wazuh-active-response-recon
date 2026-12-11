# Wazuh Active Response — Web Reconnaissance

Custom Wazuh correlation rule that detects repeated web reconnaissance from a single source and triggers an automated block. Mapped to MITRE ATT&CK **T1595.002** (Active Scanning: Vulnerability Scanning).

## The problem

The default Wazuh Active Response was configured but never fired. The `active-responses.log` stayed empty for days, despite constant scanner activity against the web server.

Investigation showed the Active Response was bound to rule `31151`, which expects a burst of HTTP 400 errors from the same IP. Real-world scanners in this environment produced 403 and 404 responses instead. The trigger was pointed at a pattern that never happened.

## The diagnosis

Working by elimination:

* Confirmed the response script existed and was executable.
* Confirmed the manager was running the expected configuration.
* Searched the alerts log: rule 31151 had never fired.
* Analysed which rules real attackers actually triggered: rule `31333` (ModSecurity blocked request) was firing consistently against reconnaissance attempts.

Root cause: the response was bound to the wrong rule for this environment.

## The solution

A custom correlation rule (ID 100300) that counts real reconnaissance events (rule 31333) from the same source IP and triggers the response when a genuine scanning pattern appears:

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

Logic: if rule 31333 fires 5 times from the same IP within 120 seconds, rule 100300 fires (level 10) and the Active Response blocks the source.

The thresholds are deliberately conservative: a single blocked request never triggers a ban, only a sustained scanning pattern does. This avoids false positives while still catching real scanners.

## Version 1 — local firewall block

The first version used the standard `firewall-drop` response on the web server, with a 600-second timeout.

Validated live in a controlled test: a simulated scanner (documentation IP `203.0.113.10`) sent repeated requests to a sensitive path. ModSecurity blocked each one with 403, rule 31333 fired, rule 100300 correlated the pattern and the firewall block was applied. The block was removed automatically on the next check cycle (~601 s).

## Version 2 — block at the edge

A local firewall block has one weakness: the attacker's traffic still has to reach the server before it is stopped.

In version 2, the Active Response runs on the Wazuh manager and calls a custom script that adds the source IP to an IP list enforced by a WAF rule at the CDN edge (Cloudflare). The attacker is stopped before reaching the infrastructure at all. The block now lasts 3600 seconds.

The API token used by the script is stored only on the manager, with permissions limited to editing that IP list. It is not part of this repository.

In production, this rule fires regularly against real scanners.

Full cycle: detect → correlate → respond at the edge → automatic release.

## Requirements

* Nginx with ModSecurity enabled and the OWASP Core Rule Set.
* ModSecurity / Nginx logs collected by the Wazuh agent, so that rule 31333 can fire.
* Without these logs, the correlation rule never fires.
* Thresholds (frequency and timeframe) should be tuned to each environment.

## Security note

All IP addresses, ports, usernames and infrastructure identifiers in this repository have been replaced with documentation values (RFC 5737) or omitted, to avoid exposing real infrastructure. This portfolio demonstrates detection logic and methodology, not any production environment.

## License

MIT — see the `LICENSE` file.
