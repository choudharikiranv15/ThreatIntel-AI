# To-do list

Planned improvements and open items, in priority order. Nothing in this file is built unless its "Today" line says so. Each item ships as its own change with tests, and is deployed only after review.

## Planned improvements

| Order | Enhancement | New external dependency | Expected value | Today |
|---|---|---|---|---|
| 1 | EPSS integration | FIRST EPSS API (already called for CVE investigations) | Very high | Partly built |
| 2 | Bulk CVE comparison | None beyond the existing providers | Very high | Not built |
| 3 | Categorised references | None | High | Not built |
| 4 | Product-based search | Possibly none | High | Partly built (feed search) |

### 1. EPSS integration (P0)

Priority: highest. Complexity: low. Idea from: CVE MCP Server.

EPSS estimates the probability that a CVE is exploited in the wild in the next 30 days. Next to CVSS and CISA KEV it helps an analyst decide what to look at first. For example, with illustrative values:

| Metric | CVE A | CVE B |
|---|---|---|
| CVSS | 9.8 | 7.5 |
| EPSS | 0.4% | 89.2% |
| CISA KEV | No | Yes |

CVE B has the stronger case for urgent attention, subject to the organisation's own exposure.

**Today:** CVE investigations call the FIRST EPSS API and report the probability, the percentile and the score date, labelled as an estimate and never as proof of exploitation. When EPSS has no score, the answer says so, and a failed call is reported as a limitation. Not built: EPSS on feed entries, and a fixed output block.

**To do:**
- Show EPSS in a fixed block in CVE answers (illustrative values):
  ```
  Exploitation intelligence
  - CVSS: 9.8 (Critical)
  - EPSS: 84.2%, higher than 98.7% of scored CVEs
  - CISA KEV: listed
  - Source: FIRST EPSS, scored YYYY-MM-DD
  ```
- Add EPSS to feed entries that name CVEs, where it does not slow the feed cycle.
- Check that a stored investigation reused from the cache is refreshed when a newer EPSS score date exists.
- Keep stating a missing or unavailable score explicitly.

Do not build a combined risk score. Show each signal on its own and let analysts weigh them against their exposure.

### 2. Bulk CVE comparison (P1)

Priority: high. Complexity: low to medium. Idea from: CVE MCP Server.

A single advisory often names several CVEs (one in the feed listed four). An analyst should not have to ask about each one separately.

Example request: "@ThreatIntel AI Compare the four CVEs in this advisory and say which ones need attention first."

Example answer (illustrative data):

| CVE | CVSS | EPSS | KEV |
|---|---|---|---|
| CVE A | 9.8 | 82% | Yes |
| CVE B | 8.1 | 24% | No |
| CVE C | 7.5 | 4% | No |
| CVE D | 6.5 | Unknown | Unknown |

The table is followed by known exploitation evidence, affected products, available fixes, missing information and references.

**Today:** the investigation tool takes one CVE per call.

**To do:**
- Accept up to five CVE IDs per request at first, with duplicates removed.
- Reuse the single-CVE investigation and its cached evidence for each CVE.
- Produce one combined answer, and keep each CVE's lookup failures visible in it.
- On the current 1 GB VM: run the CVEs one at a time or with a small limit, never with unlimited parallelism, and never a separate model call per CVE.

### 3. Categorised references (P2)

Priority: medium. Complexity: low. Idea from: CVE MCP Server.

References are kept with every fact. Grouping them by purpose makes an answer easier to review and to cite in a ticket.

| Category | Example source |
|---|---|
| Vulnerability record | NVD |
| Vendor advisory | The vendor's own bulletin |
| Known exploitation | CISA KEV |
| Exploitation probability | FIRST EPSS |
| Remediation | The vendor's patch documentation |
| Technical research | Research from the feed's trusted sources |

**Today:** each reference has a title, a URL and whether it was retrieved independently. There are no categories.

**To do:** assign categories by code from the source and the reference metadata, with no extra model call, and group references by category in the answer.

### 4. Product-based search (P1)

Priority: high. Complexity: medium.

Analysts often start from a product, not a CVE ID, for example at shift handover or after days off.

Example requests:
- "@ThreatIntel AI Show vulnerabilities published for FortiGate in the last seven days."
- "@ThreatIntel AI Were any Microsoft Exchange vulnerabilities added to CISA KEV this month?"
- "@ThreatIntel AI Show recent critical VMware vCenter advisories."

**Today:** feed search takes a product or vendor name and a number of days (1 to 365). It searches what the feed collected (posted items are kept, the rest for 30 days) and reads the sources' own feeds when that finds nothing. It has no severity or CISA KEV filter, and no result count.

**To do:**
- Add filters for severity, CISA KEV status and a result count, on top of the existing product and date search.
- Use the stored feed data and the existing sources first.
- Start with the vendors the sources cover well, and say which ones are covered.

Do not build a full CPE matching engine or an asset inventory.

## Open items

| Item | Why | Needs |
|---|---|---|
| Larger VM | Event-loop delays of up to 10 s slow replies; the post-deploy missed-mention check often cannot read a channel on the first try | A sizing decision |
| OpenClaw upgrade (2026.11.35) | The gateway runtime's dependencies have published advisories; the 26 Dec deployment was rolled back | The larger VM, and the Discord plugin upgraded in the same step |
| ConnectWise feed source | Blocked by a bot challenge from the server's cloud address | A decision: drop it or find another way to read it |
| The DFIR Report feed source | Fetched and parsed, but its posts are never stored, most likely because their publish dates fall outside the 3-day window | A decision on accepting older items not seen before |
| Off-VM backups | Backups are kept on the VM only (audit item 9) | A storage decision |
