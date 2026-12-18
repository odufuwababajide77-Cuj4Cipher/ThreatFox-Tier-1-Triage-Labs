# Case 1 — Windows RAT C2 (`Remcos` | ThreatFox IOC `2096606`)

> **Lab Note:** This write-up is part of my **ThreatFox Tier 1 Triage Labs** series. The indicator details, timestamps, ASN, and sibling entries come straight from live `abuse.ch` ThreatFox records captured on `2026-12-14`. The internal host (`FIN-LAPTOP-09` / `10.10.18.72`) and ticket ID are simulated SOC queue context so I can practice full Tier 1 alert triage and escalation end to end.

![ThreatFox Browse Feed showing Remcos C2 cluster](./screenshots/1797265211493.png)

## 1. Alert & Identification

* **Ticket ID:** `SOC-2026-1214-042`
* **Severity:** High (suspected active RAT command-and-control traffic)
* **Affected Host:** `FIN-LAPTOP-09` (`10.10.18.72`) — Windows 11 workstation
* **Observed Indicator (defanged):** `64[.]205[.]179[.]88:21901` (outbound TCP)
* **Initial Trigger:** Outbound connection on non-standard port `21901` flagged for Tier 1 enrichment.

## 2. ThreatFox Enrichment Context

Looking up `64[.]205[.]179[.]88:21901` on ThreatFox (`IOC ID: 2096606`) confirmed it is tracked as active command-and-control infrastructure rather than a random scan or passive download link:

| Field | Recorded Value |
| :--- | :--- |
| **IOC ID** | `2096606` |
| **UUID** | `3f45ba5f-f7a3-11f1-a5a3-42010aa4000a` |
| **IOC** | `64[.]205[.]179[.]88:21901` |
| **IOC Type** | `ip:port` |
| **Threat Type** | `botnet_cc` (botnet command-and-control server) |
| **Malware Family** | `Remcos` |
| **Malware Aliases** | `RemcosRAT`, `Remvio`, `Socmer` |
| **Confidence Level** | Elevated (`75%`) |
| **Is Compromised?** | `False` |
| **ASN** | `AS62610` (`ZEN-DPS`) |
| **Country** | `CN` |
| **First Seen** | `2026-12-14 09:46:33 UTC` |
| **Last Seen** | `2026-12-14 14:46:03 UTC` |
| **Reporter** | `abuse_ch` (`5 credits from ThreatFox`) |
| **Tags** | `drb-ra`, `RAT`, `RemcosRAT` |

### What stood out during review
* **`botnet_cc` changes the urgency:** ThreatFox uses `botnet_cc` for command-and-control servers, which means an outbound TCP handshake here points to potential post-exploitation beaconing rather than a blocked download page.
* **Fresh, active window:** Five hours between `First seen` (`09:46:33 UTC`) and `Last seen` (`14:46:03 UTC`) on the same day shows this listener was live when triaged, not stale cloud space.
* **`75%` confidence + `Is compromised: False`:** High enough to escalate right away while still verifying against local endpoint logs. Because it is flagged as not compromised, it is treated as dedicated attacker-controlled infrastructure rather than a hijacked legitimate site.
* **Geolocation caveat:** `AS62610` (`ZEN-DPS`) routes across shared hosting space, so `CN` reflects IP geolocation rather than attribution of who is operating the server.

## 3. Pivot Findings

On the ThreatFox browse feed at `2026-12-14 09:46 UTC`, three sibling `Remcos` entries appeared in the exact same minute under the `drb-ra`, `RAT`, and `RemcosRAT` tags:

* `85[.]192[.]56[.]151:2016`
* `66[.]92[.]183[.]140:443`
* `66[.]253[.]111[.]164:443`

Notice the port mix—standard `443` to blend in with HTTPS traffic alongside high ports like `2016` and `21901`. All three sibling `ip:port` pairs and related `drb-ra` entries were queued for perimeter firewall and DNS sweeps to check whether `FIN-LAPTOP-09` or any neighboring host talked to backup C2 listeners. 
> **Firewall Recommendation:** `64[.]205[.]179[.]88` rotates across multiple high ports under `drb-ra`, so the firewall block should cover the entire IP (`64[.]205[.]179[.]88`), not just port `21901`.

## 4. Disposition

**True Positive (Simulated) — Escalate immediately to Tier 2 / Incident Response.**

## 5. Recommended Actions

1. **Isolate `FIN-LAPTOP-09` via EDR** while keeping volatile memory intact for live-capture review.
2. **Block `64[.]205[.]179[.]88:21901`** and the sibling `2026-12-14 09:46 UTC` `Remcos` listeners (`85[.]192[.]56[.]151:2016`, `66[.]92[.]183[.]140:443`, `66[.]253[.]111[.]164:443`) at the perimeter firewall.
3. **Review process lineage on `FIN-LAPTOP-09`**, watching for document or script loaders spawning unexpected child binaries (such as `MSBuild.exe`) and any outbound sockets on `21901`, `2016`, or `443`.
4. **Reset credentials used on `FIN-LAPTOP-09`** once contained, since `Remcos` supports keylogging and screen capture.
