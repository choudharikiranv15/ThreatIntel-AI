# To-do list

Planned improvements and open items, in priority order. Nothing in this file is built unless its "Today" line says so. Each item ships as its own change with tests, and is deployed only after review.

## Planned improvements

| Order | Enhancement | New external dependency | Expected value | Today |
|---|---|---|---|---|
| 1 | EPSS integration | FIRST EPSS API (already called for CVE investigations) | Very high | Built, not yet deployed |
| 2 | Bulk CVE comparison | None beyond the existing providers | Very high | Built, not yet deployed |
| 3 | Categorised references | None | High | Built, not yet deployed |
| 4 | Product-based search | None | High | Built, not yet deployed |

### 1. EPSS integration (P0)

Priority: highest. Complexity: low. Idea from: CVE MCP Server.

EPSS estimates the probability that a CVE is exploited in the wild in the next 30 days. Next to CVSS and CISA KEV it helps an analyst decide what to look at first. For example, with illustrative values:

| Metric | CVE A | CVE B |
|---|---|---|
| CVSS | 9.8 | 7.5 |
| EPSS | 0.4% | 89.2% |
| CISA KEV | No | Yes |

CVE B has the stronger case for urgent attention, subject to the organisation's own exposure.

**Today (built, not yet deployed):**
- CVE investigations call the FIRST EPSS API and report the probability, the percentile and the score date, labelled as an estimate and never as proof of exploitation. When EPSS has no score, the answer says so, and a failed call is reported as a limitation.
- A CVE answer carries a fixed block, built by code from the investigation and added after the paragraph that names the CVE:
  ```
  Exploitation intelligence
  - CVSS: 9.8 (Critical), CVSS 3.1, from nvd@nist.gov
  - EPSS: 84.2%, the estimated chance of exploitation in the next 30 days
  - EPSS percentile: 98.7th
  - CISA KEV: listed, known to be exploited (catalog 2026.12.07)
  - Source: FIRST EPSS, scored 2026-12-27; an estimate, not evidence of exploitation
  ```
  A missing, failed or unchecked score is stated on its line, never left out.
- A stored investigation whose EPSS check was made on an earlier UTC day is refreshed instead of reused, because FIRST rescores daily.
- Feed posts list up to five of their CVEs with EPSS, and the CISA KEV digest adds the score next to each scored CVE, from one request per cycle. A failed request is said on the post. EPSS never changes what is selected.

**Live (deployed 28 Dec in `37b8bfa`):** a CVE-2024-3400 answer carried the block (EPSS 99.999%, 100th percentile, scored 2026-12-27, CISA KEV listed). The model's own text also gave the score as 100.0%; the tool now asks for it as FIRST gives it (not yet deployed).

**To do:** check a feed post that names a CVE. The first post after the deploy (28 December, 15:42) was a research article with no CVE, so it correctly had no EPSS section.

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

**Today (built, not yet deployed):**
- One request compares up to five CVEs. Duplicates are removed, the order given is kept, and any CVEs over the limit, or values that are not CVE IDs, are named in the answer.
- Each CVE goes through the single-CVE investigation, with its reuse of recent investigations and its persistence, one at a time: no parallel bursts on the 1 GB VM and no separate model call per CVE.
- The model reads a compact summary of each CVE (at most 2,400 characters). The full investigations are kept for the answer check, so a wrong figure for any compared CVE is corrected as it is for a single CVE.
- A table built by code (CVSS, EPSS and its percentile, CISA KEV, one row per CVE in the order given, with no ranking) is added after the answer's first paragraph. A CVE whose investigation failed is shown as not available, with its error under the table.

**Live (deployed 28 Dec in `37b8bfa`):** CVE-2024-3400, CVE-2023-4966 and CVE-2021-44228 compared in one call, with the table after the first paragraph and the EPSS note under it.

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

**Today (built, not yet deployed):**
- A CVE answer ends with an Evidence and references section built by code, with no extra model call. It covers the six categories above, plus the threat feed's own articles about the CVE under Technical research.
- The NVD record, Red Hat, CISA KEV, FIRST EPSS and OSV are linked as the investigation retrieved them. The other links are the ones the NVD record lists. They are grouped by NVD's reference tags (Vendor Advisory, Patch, Mitigation, Release Notes, Exploit) or, for records stored without tags, by the address, and are marked as not opened.
- Each group shows at most three links (two for research), one per site before a second from any, and counts the rest. A source that failed or was not checked is said to be.

**Live (deployed 28 Dec in `37b8bfa`):** the CVE-2024-3400 answer ended with the section: the NVD record, three Palo Alto Networks advisories, CISA KEV, FIRST EPSS and two research links. The KEV catalog page was also listed under research; it is now listed once (not yet deployed).

### 4. Product-based search (P1)

Priority: high. Complexity: medium.

Analysts often start from a product, not a CVE ID, for example at shift handover or after days off.

Example requests:
- "@ThreatIntel AI Show vulnerabilities published for FortiGate in the last seven days."
- "@ThreatIntel AI Were any Microsoft Exchange vulnerabilities added to CISA KEV this month?"
- "@ThreatIntel AI Show recent critical VMware vCenter advisories."

**Today (built, not yet deployed):**
- Feed search takes a product or vendor name and a number of days (1 to 365). It searches what the feed collected (posted items are kept, the rest for 30 days) and reads the sources' own feeds when that finds nothing or the analyst asks for the latest.
- A minimum severity keeps items of that severity or higher, as the source rated them. Items with no stated severity, such as CISA KEV entries, are left out, and the answer says so.
- A CISA KEV filter keeps items whose exploitation CISA KEV confirms: catalog entries, and CVEs the catalog lists outside a large bundle.
- A count (1 to 10) limits the items shown from each place searched. The totals still count every match.
- The filters apply to the stored items and to the sources' current feeds. No new source or service is called.
- The result names the vendor's own advisory feed when one of the sources is it (Microsoft, Palo Alto Networks, Fortinet, Cisco, AWS, Google Cloud, Splunk, Okta, ConnectWise, Google Chrome, Fluency), found from the vendor or its main products. Any other vendor is seen only through CISA, CISA ICS, CISA KEV, research and news, and the answer says the list may be incomplete.
- Request words ("vulnerabilities", "advisories", "last seven days") are not search terms.
- The model passes up to five other names of the product that it knows, such as a former name (Azure AD for Microsoft Entra ID) or the system it runs (FortiOS for FortiGate). Any of them matches, with no extra model call, and every item says which name it matched (not yet deployed).

**Live (deployed 28 Dec in `37b8bfa`):**
- "Were any Microsoft Exchange vulnerabilities added to CISA KEV in the last 90 days?" used the KEV filter and named the one CVE, added on 7 December, which a read-only check of the feed's records confirms.
- "FortiGate vulnerabilities in the last 30 days, high severity or above" found nothing, although the feed held 13 high and critical Fortinet advisories from that period. Fortinet's titles name only the flaw and the items kept only "Fortinet" as the product. Fixed, not yet deployed: Fortinet items take their product names from the advisory text, and FortiGate and FortiOS are searched as one product.

**Live (deployed 28 Dec in `647868a`):**
- "Any Azure AD vulnerabilities in the last 30 days?" The model passed Microsoft Entra ID and Entra ID, and the search found Microsoft's Entra ID elevation-of-privilege advisory and Entra news, each with the name it matched. Three items (ASP.NET and ICS advisories) matched only because "ad" appears inside other words.
- The FortiGate search still found nothing: the current feed names FortiOS, but its copy of an advisory already stored was dropped as counted.
- Fixed, not yet deployed: short words match whole, and an item counts as already found only when the stored search had more matches than it showed.

**Live (deployed 28 Dec in `2c1a7f5`):**
- FortiGate, high severity or above, 30 days: found "Missing release of memory after effective lifetime in iked" (FortiOS, CVSS 7.5, 9 December) in Fortinet's current feed, by FortiOS. Fortinet's feed confirms it is the only high or critical FortiOS advisory in that period; the others are for FortiManager, FortiAnalyzer, FortiSIEM and FortiMail. The answer said it was posted, but the result only says the feed has it; the tool's reading rules now say so (not yet deployed).
- Azure AD, 30 days: five items, all about Entra ID, including Microsoft's CVE-2026-109489 advisory; the earlier false matches are gone.

- Stored copies are not refreshed: each feed cycle reads only items published in the last 3 days (the posting age limit), so Fortinet advisories stored before 28 December keep "Fortinet" as their only product. A read-only check after the 12:37 and 15:42 cycles found all 18 Fortinet items of the last 30 days without product names, and the stored FortiGate or FortiOS search matching none. Searches still find them through the current feeds when nothing stored matches. Advisories published from 28 December on are stored with their products.

- Backfilled 28 December (owner's choice): 15 of the 18 stored Fortinet items now carry product names from Fortinet's current feed; the other 3 name no Fortinet product. The stored FortiGate or FortiOS search, high severity or above, now finds the 9 December FortiOS advisory.

Do not build a full CPE matching engine or an asset inventory.

## Open items

| Item | Why | Needs |
|---|---|---|
| Larger VM | Event-loop delays of up to 10 s slow replies; the post-deploy missed-mention check often cannot read a channel on the first try | A sizing decision |
| OpenClaw upgrade (2026.11.35) | The gateway runtime's dependencies have published advisories; the 26 Dec deployment was rolled back | The larger VM, and the Discord plugin upgraded in the same step |
| ConnectWise feed source | Blocked by a bot challenge from the server's cloud address | A decision: drop it or find another way to read it |
| The DFIR Report feed source | Fetched and parsed, but its posts are never stored, most likely because their publish dates fall outside the 3-day window | A decision on accepting older items not seen before |
| Off-VM backups | Backups are kept on the VM only (audit item 9) | A storage decision |
