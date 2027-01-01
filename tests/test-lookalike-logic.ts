/**
 * Look-alike domains (SOC audit D14; scenarios s04 and s14): names that imitate
 * a brand are named as such, worded as an inference, in lookups (also when the
 * name is reserved and never looked up), triage, email headers and the
 * answers written without a model. A brand's own domains are never flagged.
 */

import { domainToASCII } from "node:url";

import { analyseHeaders } from "../src/email/headers.js";
import { formatLookupReply, formatRefusal, formatTriageReply } from "../src/fastpath/format.js";
import { lookalikeOf } from "../src/lookup/lookalike.js";
import { runLookup, type LookupDeps, type LookupPayload } from "../src/lookup/lookup.js";
import type { LookupSourceId, SourceResult } from "../src/lookup/sources.js";
import { lookupSettings } from "../src/lookup/tool.js";
import { triageSettings } from "../src/triage/tool.js";
import { runTriage } from "../src/triage/triage.js";
import { withReservation } from "./fake-lookup-store.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

/* 1. The detector. */
{
    const s04 = lookalikeOf("login-microsoftonline.secure-verify-account.top");
    assert(s04?.brand === "Microsoft" && /"microsoftonline" in a domain registered as secure-verify-account\.top/.test(s04.how), `s04: the brand name in someone else's domain: ${s04?.how}`);

    const s14 = lookalikeOf("micros0ft-support.example");
    assert(s14?.brand === "Microsoft" && s14.how === '"micros0ft" uses 0 for o', `s14: a digit for a letter: ${s14?.how}`);
    assert(/inferred from the name alone, not reported by any source/.test(s14?.statement ?? ""), "the statement says it is an inference");
    assert((s14?.statement ?? "").includes("microsoft.com"), "and names the brand's own domain for comparison");

    assert(lookalikeOf("https://micros0ft-support.example/reset?u=finance")?.brand === "Microsoft", "a URL is judged by its host");
    assert(lookalikeOf("hxxps://micros0ft-support[.]example/reset")?.brand === "Microsoft", "a defanged URL too");

    const idn = domainToASCII("mісrosoft.com"); // Cyrillic і and с
    const cyr = lookalikeOf(idn);
    assert(idn.startsWith("xn--") && cyr?.brand === "Microsoft" && /another alphabet/.test(cyr.how) && cyr.how.includes(idn), `letters from another alphabet: ${cyr?.how}`);

    assert(/one character away from "microsoft"/.test(lookalikeOf("microsfot-login.com")?.how ?? ""), "two letters swapped");
    assert(/one character away from "outlook"/.test(lookalikeOf("outlok.com")?.how ?? ""), "a letter missing");
    assert(lookalikeOf("rnicrosoft.com")?.brand === "Microsoft", "rn for m");
    assert(lookalikeOf("paypa1.com")?.how === '"paypa1" uses 1 for l', "1 for l");
    assert(lookalikeOf("paypalsecure.net")?.brand === "PayPal", "a brand joined to a bait word");
    assert(/hosting service/.test(lookalikeOf("microsoft-login.azurewebsites.net")?.how ?? ""), "a brand on a hosting service is named as such");
    assert(lookalikeOf("apple-id-verify.com")?.brand === "Apple", "an ordinary-word brand next to a bait word");

    for (const own of ["login.microsoftonline.com", "outlook.office.com", "www.paypal.com", "aws.amazon.com", "amazon.co.uk", "accounts.google.com", "github.com", "microsoft.com"]) {
        assert(lookalikeOf(own) === null, `a brand's own domain is not flagged: ${own}`);
    }
    for (const other of ["pineapple.com", "example.com", "apple-pie-recipes.com", "outlook-magazine.org", "security-news.example", "185.220.101.47", "opmanager.pro"]) {
        assert(lookalikeOf(other) === null, `an unrelated name is not flagged: ${other}`);
    }
    console.log("✓ Look-alike names are found by alphabet, substitution, typo and brand use; brands' own domains and ordinary words are not");
}

/* 2. Lookups, triage and the answers written without a model. */
const absent = (source: LookupSourceId): SourceResult => ({ source, status: "observed_absence", checkedAt: "2026-12-27T10:00:00.000Z", reference: null, facts: null, error: null });
const deps: LookupDeps = {
    fetchSource: async (source) => absent(source),
    store: withReservation({ cachedResult: async () => null, callsToday: async () => 0, lookupsLastHour: async () => 0, recordLookup: async () => undefined }),
    history: async () => null,
};

async function testLookupAndTriage(): Promise<void> {
    const settings = lookupSettings({ requestTimeoutMs: 2000, abuseipdbApiKey: "test-key-not-real" });

    const public4 = await runLookup("login-microsoftonline.secure-verify-account.top", "discord:1", settings, deps);
    assert(!("error" in public4) && (public4 as LookupPayload).lookalike?.brand === "Microsoft", "a looked-up domain carries its look-alike finding");
    assert(!("error" in public4) && formatLookupReply(public4 as LookupPayload).includes("**Look-alike:** login-microsoftonline.secure-verify-account.top looks like an imitation of Microsoft"), "the answer without a model shows it");

    const reserved = await runLookup("micros0ft-support.example", "discord:1", settings, deps);
    assert("error" in reserved && reserved.error === "not_public", "a reserved name is still never looked up");
    assert("error" in reserved && /internal or reserved name.*looks like an imitation of Microsoft: "micros0ft" uses 0 for o/.test(reserved.message), `the refusal says it imitates Microsoft: ${"message" in reserved ? reserved.message : ""}`);
    assert("error" in reserved && formatRefusal(reserved).includes("not reported by any source"), "and the refusal without a model keeps the whole sentence");

    const plain = await runLookup("opmanager.pro", "discord:1", settings, deps);
    assert(!("error" in plain) && !("lookalike" in plain), "an ordinary domain has no look-alike field");

    const internal = await runLookup("10.0.0.5", "discord:1", settings, deps);
    assert("error" in internal && !("lookalike" in internal), "a private address gets no look-alike field");

    const alert = "From: helpdesk@micros0ft-support.example\nLink: https://micros0ft-support.example/reset?u=finance\nAlso seen: login-microsoftonline.secure-verify-account.top and 185.220.101.47";
    const triage = await runTriage(alert, "discord:1", triageSettings({ abuseipdbApiKey: "test", requestTimeoutMs: 2000 }), deps);
    assert(!("error" in triage), `the alert is triaged: ${JSON.stringify(triage).slice(0, 200)}`);
    if (!("error" in triage)) {
        const byValue = (v: string) => triage.payload.results.find((r) => r.indicator.includes(v));
        assert(/imitation of Microsoft/.test(byValue("secure-verify-account.top")?.lookalike ?? ""), "a checked domain in a triage carries the finding");
        assert((triage.payload.found.lookalikes ?? []).length === 1 && /^micros0ft-support\.example looks like an imitation of Microsoft/.test(triage.payload.found.lookalikes![0]), `a reserved name that was not checked is named once, as a look-alike: ${JSON.stringify(triage.payload.found.lookalikes)}`);
        assert(triage.payload.found.internal === 2 && !JSON.stringify(triage.payload).includes("helpdesk@"), "other internal values stay counted only");
        assert(formatTriageReply(triage.payload).includes("**Look-alike, not checked:** micros0ft-support.example"), "the triage answer without a model names it");
        assert(!byValue("185.220.101.47")?.lookalike, "an address does not");
        assert(triage.payload.notes.some((n) => /^Look-alike names \(inferred from the name alone/.test(n)), "the notes list the look-alike names");
        assert(formatTriageReply(triage.payload).includes("↳ **Look-alike:**"), "the triage answer without a model shows them");
    }
}

/* 3. Email headers. */
function testHeaders(): void {
    const headers = [
        "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=micros0ft-support.example; dkim=pass header.d=micros0ft-support.example; dmarc=pass header.from=micros0ft-support.example",
        'From: "IT Support" <helpdesk@micros0ft-support.example>',
        "Reply-To: reset@paypa1.com",
        "To: user@example.org",
        "Subject: Password expires today",
        "Message-ID: <1@micros0ft-support.example>",
    ].join("\n");
    const analysis = analyseHeaders(headers);
    assert(!("error" in analysis), "the headers are read");
    if (!("error" in analysis)) {
        const found = analysis.findings.filter((f) => f.code === "lookalike_domain");
        assert(found.length === 2 && found.every((f) => f.severity === "high"), `From and Reply-To domains are flagged as high: ${found.map((f) => f.message).join(" | ")}`);
        assert(found.some((f) => /^From domain micros0ft-support\.example looks like an imitation of Microsoft/.test(f.message)), "the From finding names the domain and the brand");
        assert(found.some((f) => /^Reply-To domain paypa1\.com looks like an imitation of PayPal/.test(f.message)), "the Reply-To finding too");
    }
    const clean = analyseHeaders('From: "News" <news@github.com>\nAuthentication-Results: mx.example.net; dmarc=pass header.from=github.com');
    assert(!("error" in clean) && !clean.findings.some((f) => f.code === "lookalike_domain"), "a brand's own sender domain is not flagged");
}

await testLookupAndTriage();
testHeaders();
console.log("✓ Lookups, refusals, triage, email headers and model-free answers name look-alike domains as an inference");

if (failures.length > 0) {
    console.error("\n❌ Look-alike domain logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nLook-alike domain logic tests PASSED");
}
