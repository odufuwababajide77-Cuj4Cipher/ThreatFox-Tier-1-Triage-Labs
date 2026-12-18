# Case 2 — macOS Infostealer & Crypto Wallet Exfiltration (`AMOS` | ThreatFox IOC `2101238`)

> **Lab Note:** Part of my **ThreatFox Tier 1 Triage Labs** series. All indicator values, timestamps, ASN data, tags, reference links, and sibling URLs come from live `abuse.ch` ThreatFox records captured on `2026-12-17`–`2026-12-18`. The macOS host (`DES-MACBOOK-04` / `10.10.24.61`) and ticket ID are simulated SOC queue context.

![ThreatFox AMOS Family Overview](<img src="./screenshots/threatfox-case-2.png" alt="AMOS family overview screenshot" width="800" />)
![ThreatFox Database Entry for IOC 2101238](<img src="./screenshots/threatfox-case-2-second-image.png" alt="ThreatFox IOC 2101238 detail screenshot" width="800" />)

## 1. Alert & Identification

* **Ticket ID:** `SOC-2026-1217-089`
* **Severity:** High (suspected macOS infostealer & crypto wallet exfiltration)
* **Affected Host:** `DES-MACBOOK-04` (`10.10.24.61`) — macOS workstation
* **Observed Indicator (defanged):** `hxxps://youtb5st[.]top/api/restore/data` (outbound HTTPS)
* **Scope Note:** This record captures the backend/exfiltration side of `AMOS`; the earlier `ClickFix` / `Foxveil` lure framing was not directly proven on this single entry and should be checked separately in browser/Terminal telemetry.

## 2. ThreatFox Enrichment Context

| Field | Recorded Value |
| :--- | :--- |
| **IOC ID** | `2101238` |
| **UUID** | `b4e93ff8-f97b-11f1-a5a3-42010aa4000a` |
| **IOC** | `hxxps://youtb5st[.]top/api/restore/data` |
| **IOC Type** | `url` |
| **Threat Type** | `botnet_cc` |
| **Malware Family** | `AMOS` |
| **Malware Alias** | `Atomic macOS Stealer` |
| **Confidence Level** | High (`100%`) |
| **Is Compromised?** | `False` |
| **ASN** | `AS13335` (`CLOUDFLARENET`) |
| **Country** | `US` |
| **First Seen** | `2026-12-17 10:39:31 UTC` |
| **Last Seen** | `never` |
| **Reporter** | `0lethras` (`5 credits from ThreatFox`) |
| **Tags** | `AtomicStealer`, `exfil`, `exodus`, `macOS`, `MacSync`, `PamStealer`, `stealer`, `wallet-stealer` |
| **Reference** | `https://intel.breakglass.tech/post/amos-stealer-v3-fully-decrypted-triple-s-box-encrypted-tier-c2-infrastructure` |

### Key Takeaways
* **Block the domain, not the CDN IP:** `youtb5st[.]top` sits behind Cloudflare (`AS13335`). Blocking the resolved IP risks breaking unrelated traffic; containment starts at DNS/proxy domain blocking.
* **Wallet & credential focus:** Tags like `exfil`, `exodus`, `MacSync`, `PamStealer`, and `wallet-stealer` point straight to macOS credential and crypto wallet theft.
* **Reference context:** The linked Intel Breakglass write-up provides extra technical background on AMOS v3 C2 infrastructure for Tier 2 review.

## 3. Pivot Findings

Sibling `2026-12-17 10:39 UTC` paths under `youtb5st[.]top`:
* `hxxps://youtb5st[.]top`
* `hxxps://youtb5st[.]top/api/sync`
* `hxxps://youtb5st[.]top/api/restore/ui/exodus?a=26be1d64a1b036e7`
* `hxxps://youtb5st[.]top/api/restore/ui/trezor?a=26be1d64a1b036e7`

Same-day `AMOS` family pivots (`2026-12-17 12:16:20–24 UTC` `/contact` cluster):
* `hxxp://206[.]189[.]100[.]44/contact`
* `hxxp://167[.]99[.]36[.]173/contact`
* `hxxp://209[.]38[.]36[.]142/contact`
* `hxxp://152[.]42[.]134[.]178/contact`
* `hxxp://142[.]93[.]137[.]100/contact`

## 4. Disposition

**True Positive (Simulated) — Escalate immediately to Tier 2 / Incident Response.**

## 5. Recommended Actions

1. **Isolate `DES-MACBOOK-04`** via EDR to halt active exfiltration.
2. **Block `youtb5st[.]top`** at DNS/proxy and sweep logs for the sibling `/api/` paths and `/contact` endpoints.
3. **Check macOS artifacts:** MDM/EDR check-in status, recent Terminal/`osascript`/`curl` execution, Keychain access, and whether wallet apps (`Exodus`, `Trezor`) are installed.
4. **Rotate credentials & sessions** used on the host after containment; flag personal wallet seed-phrase risk if personal apps were present.
