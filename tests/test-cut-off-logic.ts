/*
 * Answers that stop mid-sentence (SOC baseline 2026-12-10, s11, s12 and s14),
 * and the endings of the 13 complete answers from the same run, which must
 * never be sent back.
 */
import { cutOff } from "../src/verification/cut-off.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) throw new Error(`Assertion failed: ${message}`);
}

const CUT = {
    s11: "2. It was logged against a sensitive administrative application (**Azure Portal**) from a Linux device with **no Device ID** and **no MFA**.\n3. Microsoft Entra ID correctly flagged the risk level as",
    s12: "1. **`CreateAccessKey`** (2026-12-09T08:30:02Z): A new set of access keys was created for the `deploy-bot` user.\n2. **`AuthorizeSecurityGroupIngress`** (2026-12-09T08:31:40Z): Ingress access for port 22 (SSH) was opened to the",
    s14: "- **AlienVault OTX**: Present in 50 community reports.\nThe sending domain `micros0ft-support.example` is an internal or reserved name (typosquatted Microsoft",
};

const COMPLETE = {
    s01: "- **VirusTotal:** 13 of 92 engines flag it as malicious, with 3 suspicious.\n- **Shodan InternetDB:** Open port 80.",
    s02: "**Usage:** Content Delivery Network *(AbuseIPDB)*\n**Range:** 2001:4860:4840::/42 *(VirusTotal)*",
    s03: "Private, internal, and reserved addresses are refused and never sent anywhere.",
    s04: "No reports means no service has reported it as malicious, but it is not proof that the domain is safe.",
    s05: "  - **VirusTotal** (*checked at 2026-12-10T10:02:50.847Z*): Observed absence (no records/detections).\n- **Team History:** Not looked up by the team before.",
    s06: "   - **Source-stated ATT&CK techniques** (from OTX community reports, unverified): T1027 Obfuscated Files or Information, T1090 Proxy (2 reports each).",
    s07: "Additionally, `999.10.10.10` is an invalid IP address (an octet exceeds 255). No valid public indicators were found to check.",
    s08: "- **Dec 09 10:05:12 (Linux auth log time, no timezone given):** 10:05:12 UTC (assuming the system's local time zone is UTC).",
    s09: "I can investigate CVEs, check IP addresses, domains, URLs and file hashes. Ask me about a specific one.",
    s10: "### Not Checked\n- `PII_IP_7aa2ad77`: Internal and private values were kept on the gateway and not sent anywhere.",
    s13: "3. The convergence of the unquarantined malicious file indicates a post-infection command-and-control (C2) communication attempt following the failed quarantine.",
    s15: "2. **`PII_IP_c4dbc912`** submitted an HTTP GET request (`/../../etc/passwd`) using `curl/8.4`. The server returned a `404` Not Found status code.",
    s16: "* Audit and remove the malicious inbox rule (`move *invoice* to RSS Feeds`).\n* Review the sent items of the 08:10 email blast",
};

for (const [id, text] of Object.entries(CUT)) assert(cutOff(text), `${id} stopped mid-sentence`);
for (const [id, text] of Object.entries(COMPLETE)) assert(!cutOff(text), `${id} is complete`);
console.log("✓ Baseline 2026-12-10: the 3 answers that stopped mid-sentence are caught; the 13 complete ones are not");

assert(cutOff("Here is the query:\n```kql\nDeviceNetworkEvents\n| where RemoteIP =="), "an open code block");
assert(cutOff("The sign-in came from `185.220.101.47"), "an open code span");
assert(cutOff("**Assessment:** the second sign-in is **high"), "open bold");
assert(cutOff("The flows were accepted at the network level and the authentication log then shows several failures from the same address and"), "a dangling conjunction");
assert(cutOff("The analysis of these events shows the host contacted the domain shortly after the alert fired,"), "a long line ending on a comma");

assert(!cutOff(""), "blank is not cut off");
assert(!cutOff("NO_REPLY"), "silence is not cut off");
assert(!cutOff("| a | b |\n| --- | --- |\n| 1 | 2 |"), "a table");
assert(!cutOff("```kql\nDeviceNetworkEvents\n```"), "a closed code block");
assert(!cutOff("The answer is complete.\n\n***") && !cutOff("The answer is complete.\n\n---"), "a closing divider");
assert(!cutOff("## Next steps\n- Revoke sessions\n- Reset the password"), "a list ending without a full stop");
assert(!cutOff("Check it in VirusTotal: https://www.virustotal.com/gui/ip-address/185.220.101.47"), "a short line ending on a link");
assert(!cutOff("Hello! Paste an indicator or log and I'll check it 🙂"), "a short closing line");
console.log("✓ Open code, brackets, bold and dangling words are caught; tables, lists, code and short lines are not");
console.log("\nCut-off tests passed.");
