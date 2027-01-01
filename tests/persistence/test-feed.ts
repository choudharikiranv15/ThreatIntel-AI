/*
 * The threat feed against real PostgreSQL: cycles, persistence across
 * restarts, deduplication, updates, limits, provider failures, leases, and
 * delivery through the shared outbox. Sources are replaced by fixed items.
 */
import "./test-database-guard.js";
import type { ScopeConfig } from "../../src/feed/classify.js";
import { runFeedCycleIfDue, type FeedCycleDeps } from "../../src/feed/cycle.js";
import type { FeedSettings } from "../../src/feed/runtime.js";
import { DEFAULT_SELECTION } from "../../src/feed/select.js";
import * as feedStore from "../../src/feed/store.js";
import { buildFeedTools } from "../../src/feed/tools.js";
import type { FeedSourceId, RawItem } from "../../src/feed/types.js";
import type { Deliverer } from "../../src/watch/delivery.js";
import { deliverPending } from "../../src/watch/service.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const SCOPE: ScopeConfig = {
    bioPharmaTerms: [],
    bioPharmaProducts: ["LabWare LIMS"],
    securityProducts: ["FortiGate"],
    logSources: ["Entra ID"],
};

const today = () => new Date().toISOString();

function raw(overrides: Partial<RawItem> & Pick<RawItem, "itemKey" | "title">): RawItem {
    return {
        source: "fortinet",
        url: `https://example.test/${encodeURIComponent(overrides.itemKey)}`,
        publishedAt: today(),
        text: "",
        cves: [],
        severity: "unknown",
        exploitationClaim: null,
        products: [],
        platforms: [],
        sectors: [],
        iocs: [],
        kevListed: false,
        ...overrides,
    };
}

/* What each fake source returns, and which ones fail. */
type World = { items: Partial<Record<FeedSourceId, RawItem[]>>; failing: Set<FeedSourceId>; kev: Set<string>; calls: number };

function world(): World {
    return { items: {}, failing: new Set(), kev: new Set(), calls: 0 };
}

function deps(state: World, overrides: Partial<FeedCycleDeps> = {}): FeedCycleDeps {
    return {
        owner: "feed-worker-a",
        sources: ["cisa-kev", "fortinet", "aws", "cisco"],
        fetchSource: async (source) => {
            state.calls += 1;

            if (state.failing.has(source)) {
                throw new Error(`HTTP 503 from ${source}`);
            }

            return state.items[source] ?? [];
        },
        kevCves: async () => state.kev,
        scope: SCOPE,
        selection: { ...DEFAULT_SELECTION, maxPostsPerCycle: 3 },
        intervalHours: 3,
        ...overrides,
    };
}

async function reset(): Promise<void> {
    await db.query("DELETE FROM public.watch_events WHERE channel = 'feed'");
    await db.query("DELETE FROM public.feed_items");
    await db.query("DELETE FROM public.feed_runs");
    await db.query(
        `UPDATE public.feed_state
         SET next_run_at = now() - interval '1 minute', last_run_at = NULL, last_success_at = NULL,
             last_published_at = NULL, consecutive_failures = 0, last_error = NULL,
             lease_owner = NULL, lease_expires_at = NULL
         WHERE id = 1`,
    );
}

async function makeDue(): Promise<void> {
    await db.query("UPDATE public.feed_state SET next_run_at = now() - interval '1 minute' WHERE id = 1");
}

async function posts(): Promise<Array<{ target: string; message: string; delivery_status: string; message_ids: string[] }>> {
    // Everything the feed channel posts except hunting queries, which have their own test.
    const { rows } = await db.query("SELECT target, message, delivery_status, message_ids FROM public.watch_events WHERE channel = 'feed' AND field <> 'feed_hunt' ORDER BY observed_at");

    return rows;
}

/* ------------------------------------------------------------------------- */

async function testFirstCycleAndDedupe(): Promise<void> {
    await reset();

    const state = world();

    state.kev.add("CVE-2026-7001");
    state.items["cisa-kev"] = [raw({ source: "cisa-kev", itemKey: "kev:CVE-2026-7001", title: "CVE-2026-7001 FortiGate SSL-VPN overflow", cves: ["CVE-2026-7001"], kevListed: true, products: ["Fortinet FortiGate"] })];
    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-001", title: "FortiGate SSL-VPN heap overflow", cves: ["CVE-2026-7001"], severity: "critical" })];
    state.items.aws = [raw({ source: "aws", itemKey: "aws:2026-001-aws", title: "Printer driver note", severity: "low" })];

    const result = await runFeedCycleIfDue(deps(state));

    assert(result?.status === "success", `the first cycle succeeds: ${JSON.stringify(result)}`);
    assert(result.counts.discovered === 3 && result.counts.newItems === 3, "every collected item is recorded");
    assert(result.counts.selected === 1 && result.counts.duplicatesSuppressed === 1 && result.counts.filtered === 1, `one post, one duplicate, one filtered: ${JSON.stringify(result.counts)}`);

    const [post] = await posts();

    assert(post && post.message.includes("**Threat Name:**") && post.message.includes("**IOCs to Hunt:**"), "the post is saved, already formatted, before any send");
    assert(post.delivery_status === "pending", "it waits in the outbox for delivery");

    const { rows: [item] } = await db.query("SELECT * FROM public.feed_items WHERE item_key = $1", [post.target]);

    assert(item.url && item.retrieved_at && item.first_seen_at && item.priority === "P1" && item.exploitation === "confirmed", "provenance, timestamps, priority, and exploitation are stored");

    /* Not due again: nothing runs. */
    assert((await runFeedCycleIfDue(deps(state))) === null, "a cycle runs only when due");

    console.log("✓ A cycle records every item, posts one per threat, and stores provenance");
}

async function testRestartNeverReposts(): Promise<void> {
    /* A different process, as after a gateway restart, sees the same items. */
    const state = world();

    state.kev.add("CVE-2026-7001");
    state.items["cisa-kev"] = [raw({ source: "cisa-kev", itemKey: "kev:CVE-2026-7001", title: "CVE-2026-7001 FortiGate SSL-VPN overflow", cves: ["CVE-2026-7001"], kevListed: true, products: ["Fortinet FortiGate"] })];
    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-001", title: "FortiGate SSL-VPN heap overflow", cves: ["CVE-2026-7001"], severity: "critical" })];

    await makeDue();

    const result = await runFeedCycleIfDue(deps(state, { owner: "feed-worker-after-restart" }));

    assert(result?.counts.selected === 0, `a restart must not post anything again: ${JSON.stringify(result?.counts)}`);
    assert((await posts()).length === 1, "still exactly one post");

    console.log("✓ After a restart, previously posted items are never posted again");
}

async function testMaterialUpdate(): Promise<void> {
    /* The suppressed vendor advisory now publishes indicators: new hunting value. */
    const state = world();

    state.kev.add("CVE-2026-7001");
    state.items.fortinet = [raw({
        itemKey: "fortinet:FG-IR-26-001",
        title: "FortiGate SSL-VPN heap overflow",
        cves: ["CVE-2026-7001"],
        severity: "critical",
        iocs: [{ type: "ipv4", value: "203.0.113[.]9", source: "https://example.test/fg" }],
    })];

    await makeDue();

    // The first cycle posted this advisory (critical outranks the KEV entry's unknown severity),
    // so new indicators are an update, and updates wait out the cooldown.
    const inCooldown = await runFeedCycleIfDue(deps(state));

    assert(inCooldown?.counts.updatedItems === 1 && inCooldown.counts.deferred === 1 && inCooldown.counts.selected === 0, `an update within the cooldown is reconsidered but waits: ${JSON.stringify(inCooldown?.counts)}`);

    await db.query("UPDATE public.feed_items SET last_published_at = last_published_at - interval '2 days' WHERE last_published_at IS NOT NULL");
    await makeDue();

    const withIocs = await runFeedCycleIfDue(deps(state));

    assert(withIocs?.counts.selected === 1, `after the cooldown, the update with indicators is posted: ${JSON.stringify(withIocs?.counts)}`);
    assert((await posts()).at(-1)?.message.includes("`203.0.113[.]9`"), "the new post carries the indicator exactly");

    /* A posted P2 later confirmed exploited: an urgent update, despite the cooldown. */
    await reset();

    const p2 = world();

    p2.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-002", title: "FortiGate admin bypass", cves: ["CVE-2026-7002"], severity: "critical" })];

    await runFeedCycleIfDue(deps(p2));
    assert((await posts()).length === 1, "the P2 is posted");

    p2.kev.add("CVE-2026-7002");
    await makeDue();

    const confirmed = await runFeedCycleIfDue(deps(p2));
    const all = await posts();

    assert(confirmed?.counts.selected === 1 && all.length === 2 && all[1].message.includes("(updated)"), "newly confirmed exploitation is posted as an update");

    /* Unchanged after that: nothing more. */
    await makeDue();
    await runFeedCycleIfDue(deps(p2));
    assert((await posts()).length === 2, "an unchanged item is not posted a third time");

    console.log("✓ Material updates are reconsidered and posted once; unchanged items are not");
}

async function testLimitsAndQueue(): Promise<void> {
    await reset();

    const state = world();

    state.items.fortinet = Array.from({ length: 5 }, (_, index) =>
        raw({ itemKey: `fortinet:FG-LIMIT-${index}`, title: `FortiGate flaw ${index}`, cves: [`CVE-2026-71${index}0`], severity: "critical" }),
    );
    state.items.cisco = [raw({ source: "cisco", itemKey: "cisco:pharma-1", title: "Flaw in LabWare LIMS integration", severity: "high" })];

    const first = await runFeedCycleIfDue(deps(state, { selection: { ...DEFAULT_SELECTION, maxPostsPerCycle: 2 } }));
    const posted = await posts();

    assert(first?.counts.selected === 2 && first.counts.deferred === 4, `the limit holds and the rest wait: ${JSON.stringify(first?.counts)}`);
    assert(posted.some((post) => post.target === "cisco:pharma-1"), "the P1 item is among the posts");

    /* The sources no longer list them; waiting items still get their turn. */
    state.items = {};
    await makeDue();

    const second = await runFeedCycleIfDue(deps(state, { selection: { ...DEFAULT_SELECTION, maxPostsPerCycle: 2 } }));

    assert(second?.counts.selected === 2 && (await posts()).length === 4, "deferred items are posted in a later cycle");

    console.log("✓ The per-cycle limit holds, P1 goes first, and deferred items are kept for later cycles");
}

async function testKevDigest(): Promise<void> {
    await reset();

    const state = world();
    const mitel = ["CVE-2026-8101", "CVE-2026-8102", "CVE-2026-8103"];

    mitel.forEach((cve) => state.kev.add(cve));
    state.kev.add("CVE-2026-8200");
    state.items["cisa-kev"] = [
        ...mitel.map((cve) => raw({ source: "cisa-kev", itemKey: `kev:${cve}`, title: `${cve} Mitel MiCollab flaw`, cves: [cve], kevListed: true, products: ["Mitel MiCollab"] })),
        raw({ source: "cisa-kev", itemKey: "kev:CVE-2026-8200", title: "CVE-2026-8200 FortiGate flaw", cves: ["CVE-2026-8200"], kevListed: true, products: ["FortiGate"] }),
    ];

    const result = await runFeedCycleIfDue(deps(state, { selection: { ...DEFAULT_SELECTION, maxPostsPerCycle: 1, urgentBypass: false } }));
    const sent = await posts();
    const digest = sent.filter((p) => p.target === "feed:kev-digest");
    const own = sent.filter((p) => p.target === "kev:CVE-2026-8200");

    assert(result?.counts.selected === 4, `four items selected: ${JSON.stringify(result?.counts)}`);
    assert(sent.length === 2 && digest.length === 1 && own.length === 1, `one digest post and one post for our tool: ${sent.map((p) => p.target).join(", ")}`);
    assert(/Mitel MiCollab\*\* \(3\)/.test(digest[0].message) && digest[0].delivery_status === "pending", "the digest lists the three Mitel CVEs on one line and waits for delivery");

    const { rows } = await db.query("SELECT item_key, state, state_reason, last_published_at FROM public.feed_items WHERE item_key = ANY($1)", [mitel.map((cve) => `kev:${cve}`)]);

    assert(rows.length === 3 && rows.every((r) => r.state === "published" && r.state_reason === "listed in the CISA KEV digest" && r.last_published_at), "each listed item is recorded as published, so it is never posted again");

    /* The next cycle: nothing new, so no second digest. */
    await makeDue();
    await runFeedCycleIfDue(deps(state));

    assert((await posts()).filter((p) => p.target === "feed:kev-digest").length === 1, "a digest is posted once");

    console.log("✓ Exploited products outside our scope share one digest post, recorded as published");
}

/* To-do item 1: posts carry EPSS from one request for the posted CVEs; it never changes what is posted. */
async function testEpss(): Promise<void> {
    const setup = () => {
        const state = world();
        const mitel = ["CVE-2026-8101", "CVE-2026-8102"];
        mitel.forEach((cve) => state.kev.add(cve));
        state.kev.add("CVE-2026-8200");
        state.items["cisa-kev"] = [
            ...mitel.map((cve) => raw({ source: "cisa-kev", itemKey: `kev:${cve}`, title: `${cve} Mitel MiCollab flaw`, cves: [cve], kevListed: true, products: ["Mitel MiCollab"] })),
            raw({ source: "cisa-kev", itemKey: "kev:CVE-2026-8200", title: "CVE-2026-8200 FortiGate flaw", cves: ["CVE-2026-8200"], kevListed: true, products: ["FortiGate"] }),
        ];
        state.items.aws = [raw({ source: "aws", itemKey: "aws:2026-002-aws", title: "Printer driver note", cves: ["CVE-2026-8300"], severity: "low" })];
        return state;
    };
    const selection = { selection: { ...DEFAULT_SELECTION, maxPostsPerCycle: 1, urgentBypass: false } };

    await reset();
    const asked: string[][] = [];
    const result = await runFeedCycleIfDue(deps(setup(), {
        ...selection,
        epssScores: async (cves) => {
            asked.push([...cves].sort());
            return new Map([["CVE-2026-8200", { probability: 0.842, percentile: 0.987, scoreDate: "2026-12-27" }], ["CVE-2026-8101", { probability: 0.31, percentile: 0.9, scoreDate: "2026-12-27" }]]);
        },
    }));
    const sent = await posts();
    const own = sent.find((p) => p.target === "kev:CVE-2026-8200");
    const digest = sent.find((p) => p.target === "feed:kev-digest");

    assert(asked.length === 1 && JSON.stringify(asked[0]) === JSON.stringify(["CVE-2026-8101", "CVE-2026-8102", "CVE-2026-8200"]), `one request, only for the posted CVEs: ${JSON.stringify(asked)}`);
    assert(own?.message.includes("- `CVE-2026-8200`: 84.2%, 98.7th percentile (scored 2026-12-27)"), `the post carries its CVE's EPSS: ${own?.message}`);
    assert(digest?.message.includes("`CVE-2026-8101` (EPSS 31%)") && !digest.message.includes("`CVE-2026-8102` (EPSS"), `the digest carries EPSS where scored: ${digest?.message}`);

    await reset();
    const without = await runFeedCycleIfDue(deps(setup(), selection));
    assert(JSON.stringify(without?.counts) === JSON.stringify(result?.counts), `EPSS never changes what is selected: ${JSON.stringify(without?.counts)} vs ${JSON.stringify(result?.counts)}`);
    assert(!(await posts()).some((p) => p.message.includes("EPSS")), "with no EPSS source, posts carry none");

    await reset();
    await runFeedCycleIfDue(deps(setup(), { ...selection, epssScores: async () => null }));
    assert((await posts()).find((p) => p.target === "kev:CVE-2026-8200")?.message.includes("-# EPSS could not be checked this cycle."), "a failed request is said on the post");

    await reset();
    const failing = await runFeedCycleIfDue(deps(setup(), { ...selection, epssScores: async () => { throw new Error("boom"); } }));
    assert(failing?.status === "success" && (await posts()).length === 2, "a thrown error never stops the cycle");

    console.log("✓ Posts carry EPSS from one request for the posted CVEs, and it never changes what is posted");
}

async function testEmptyCycle(): Promise<void> {
    await reset();

    const state = world();

    state.items.aws = [raw({ source: "aws", itemKey: "aws:noise", title: "Documentation fix", severity: "low" })];

    const result = await runFeedCycleIfDue(deps(state));

    assert(result?.status === "success" && result.counts.selected === 0, "a cycle with nothing worth posting succeeds");
    assert((await posts()).length === 0, "and posts nothing");

    console.log("✓ An empty cycle produces no messages");
}

async function quietNotices(): Promise<Array<{ message: string; delivery_status: string }>> {
    const { rows } = await db.query(
        "SELECT message, delivery_status FROM public.watch_events WHERE channel = 'feed' AND field = 'quiet_notice' ORDER BY observed_at",
    );

    return rows;
}

async function testQuietNotice(): Promise<void> {
    await reset();

    const state = world();

    state.items.aws = [raw({ source: "aws", itemKey: "aws:noise", title: "Documentation fix", severity: "low" })];

    /* Off unless asked for: other deployments keep a silent channel. */
    await runFeedCycleIfDue(deps(state));
    assert((await quietNotices()).length === 0, "without the setting, a quiet cycle posts nothing");

    /* A quiet cycle posts one notice with a concept. */
    await makeDue();
    await runFeedCycleIfDue(deps(state, { quietNotice: true }));

    const [first] = await quietNotices();

    assert(
        first?.delivery_status === "pending" &&
        first.message.includes("There's no latest feed in the last 3 hours.") &&
        /\*\*What is .+\?\*\*/.test(first.message),
        `a quiet cycle posts the notice and a concept: ${first?.message}`,
    );
    assert((await posts()).filter((post) => post.target !== "feed:quiet").length === 0, "the notice is not a threat post");

    /* Not delivered before the next cycle: dropped, never sent late. The next notice has a new concept. */
    await makeDue();
    await runFeedCycleIfDue(deps(state, { quietNotice: true }));

    const afterSecond = await quietNotices();

    assert(afterSecond.length === 2 && afterSecond[0].delivery_status === "not_deliverable", "an undelivered notice is cancelled by the next cycle");
    assert(afterSecond[1].delivery_status === "pending" && afterSecond[1].message !== afterSecond[0].message, "each notice carries the next concept");

    /* It is delivered to the feed channel like any post, once. */
    const sent: string[] = [];
    const feedDeliverer: Deliverer = async (text) => (sent.push(text), { status: "sent", messageIds: ["q1"] });

    await deliverPending({ owner: "q", check: undefined as never, deliverer: null, feedDeliverer });
    await deliverPending({ owner: "q", check: undefined as never, deliverer: null, feedDeliverer });

    assert(sent.length === 1 && sent[0] === afterSecond[1].message, "only the current notice is delivered, once");

    /* A cycle with a real post has no notice. */
    state.items.fortinet = [raw({ itemKey: "fortinet:FG-QUIET-1", title: "FortiGate flaw", severity: "critical" })];
    await makeDue();
    await runFeedCycleIfDue(deps(state, { quietNotice: true }));

    assert((await quietNotices()).length === 2, "a cycle that posts a threat adds no notice");

    /* Every source down: no notice, because 'no new feed' would be untrue. */
    for (const source of ["cisa-kev", "fortinet", "aws", "cisco"] as const) {
        state.failing.add(source);
    }

    await makeDue();
    await runFeedCycleIfDue(deps(state, { quietNotice: true }));

    assert((await quietNotices()).length === 2, "a failed cycle never claims there is no new feed");

    /* Some sources down and nothing new: the notice says coverage was partial. */
    state.failing.delete("aws");
    state.failing.delete("cisa-kev");
    state.items.fortinet = [];
    await db.query("UPDATE public.feed_state SET next_run_at = now() - interval '1 minute', lease_owner = NULL, lease_expires_at = NULL WHERE id = 1");
    await runFeedCycleIfDue(deps(state, { quietNotice: true }));

    const last = (await quietNotices()).at(-1);

    assert(/2 of 4 sources could not be checked/.test(last?.message ?? ""), `a partial quiet cycle states its coverage: ${last?.message}`);

    console.log("✓ Quiet cycles post one current notice with a concept; failed cycles stay silent");
}

async function testResearchItems(): Promise<void> {
    await reset();

    const iocs = [
        { type: "ipv4" as const, value: "203.0.113[.]77", source: "https://example.test/a", note: "May be shared infrastructure." },
        { type: "domain" as const, value: "bad-host[.]example", source: "https://example.test/a" },
        { type: "sha256" as const, value: "a".repeat(64), source: "https://example.test/a" },
    ];
    const state = world();

    state.items.cisco = [raw({ source: "dfir-report", itemKey: "dfir-report:intrusion-a", title: "Intrusion report: loader to ransomware", research: true, iocs })];

    const first = await runFeedCycleIfDue(deps(state, { scope: { bioPharmaTerms: [], bioPharmaProducts: [], securityProducts: [], logSources: [] } }));
    const [post] = await posts();

    assert(first?.counts.selected === 1, `a research article with indicators is posted with empty scope lists: ${JSON.stringify(first?.counts)}`);
    assert(
        post.message.includes("`203.0.113[.]77`") && post.message.includes("`bad-host[.]example`") && /Source note: May be shared infrastructure/.test(post.message),
        "the post carries the indicators exactly, and the source's caution",
    );

    const { rows: [stored] } = await db.query("SELECT iocs, priority FROM public.feed_items WHERE item_key = 'dfir-report:intrusion-a'");

    assert(stored.priority === "P3" && stored.iocs.length === 3 && stored.iocs[0].source === "https://example.test/a", "indicators are stored with their source");

    /* Another article about the same intrusion, with the same indicators. */
    state.items.aws = [raw({ source: "unit42", itemKey: "unit42:intrusion-a", title: "Another look at the loader", research: true, iocs: iocs.slice(0, 2) })];
    await makeDue();

    const second = await runFeedCycleIfDue(deps(state));

    assert(second?.counts.selected === 0 && second.counts.duplicatesSuppressed === 1, `the same threat is not posted twice: ${JSON.stringify(second?.counts)}`);
    assert((await posts()).length === 1, "still one post");

    console.log("✓ Research items post their indicators once per threat");
}

async function testProviderFailures(): Promise<void> {
    await reset();

    const state = world();

    state.failing.add("cisco");
    state.failing.add("aws");
    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-003", title: "FortiGate flaw", severity: "critical" })];

    const partial = await runFeedCycleIfDue(deps(state));

    assert(partial?.status === "partial", `a failed source makes the run partial: ${partial?.status}`);
    assert(partial.counts.selected === 1, "the remaining sources are still evaluated and posted");
    assert(
        partial.providers.filter((provider) => provider.status === "failed").every((provider) => /503/.test(provider.error ?? "")),
        "each failure is recorded with its error",
    );

    /* Every source down: a failed run, never an empty success. */
    await reset();

    const down = world();

    for (const source of ["cisa-kev", "fortinet", "aws", "cisco"] as const) {
        down.failing.add(source);
    }

    const failed = await runFeedCycleIfDue(deps(down));
    const stateRow = await feedStore.getFeedState();
    const nextIn = (new Date(stateRow!.nextRunAt).getTime() - Date.now()) / 60_000;

    assert(failed?.status === "failed", "when every source fails, the run is failed");
    assert(stateRow?.consecutiveFailures === 1 && stateRow.lastSuccessAt === null && /every source failed/.test(stateRow.lastError ?? ""), "the failure is recorded");
    assert(nextIn > 25 && nextIn < 35, `a failed run retries in 30 minutes, not 3 hours: ${nextIn}`);
    assert((await posts()).length === 0, "nothing is posted");

    const runs = await feedStore.recentRuns(1);

    assert(runs[0].status === "failed" && runs[0].providers.length === 4, "the run and each source outcome are kept for status");

    console.log("✓ One failing source blocks nothing; all failing is a recorded failure with a retry");
}

async function testLeasesAndRecovery(): Promise<void> {
    await reset();

    const state = world();

    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-004", title: "FortiGate flaw", severity: "critical" })];

    /* Two gateways at once: one cycle. */
    const [a, b] = await Promise.all([
        runFeedCycleIfDue(deps(state, { owner: "gateway-1" })),
        runFeedCycleIfDue(deps(state, { owner: "gateway-2" })),
    ]);

    assert([a, b].filter(Boolean).length === 1, "only one gateway runs a cycle");
    assert((await posts()).length === 1, "and the item is posted once");

    /* A gateway crashed mid-cycle; after its lease expires, another recovers the schedule. */
    await db.query(
        `UPDATE public.feed_state
         SET next_run_at = now() - interval '2 hours', lease_owner = 'crashed-gateway', lease_expires_at = now() + interval '10 minutes'
         WHERE id = 1`,
    );

    assert((await runFeedCycleIfDue(deps(state, { owner: "gateway-3" }))) === null, "a live lease blocks other gateways");

    await db.query("UPDATE public.feed_state SET lease_expires_at = now() - interval '1 second' WHERE id = 1");

    const recovered = await runFeedCycleIfDue(deps(state, { owner: "gateway-3" }));
    const stateRow = await feedStore.getFeedState();

    assert(recovered?.status === "success" && stateRow?.leaseOwner === null, "after expiry, the overdue cycle runs and releases the lease");
    assert(new Date(stateRow!.nextRunAt).getTime() - Date.now() > 2.5 * 3_600_000, "the next cycle is scheduled one interval ahead, in the database");

    /* A cycle whose lease passed to another gateway mid-way queues no post and does not reschedule (audit P1-G). */
    await reset();
    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-005", title: "FortiGate flaw two", severity: "critical" })];

    const slow = deps(state, {
        owner: "gateway-slow",
        fetchSource: async (source) => {
            // The lease expires during collection and another gateway takes it.
            await db.query("UPDATE public.feed_state SET lease_owner = 'gateway-new', lease_expires_at = now() + interval '10 minutes' WHERE id = 1");
            return state.items[source] ?? [];
        },
    });
    const stale = await runFeedCycleIfDue(slow).then(() => "finished", (error: unknown) => (error instanceof feedStore.FeedLeaseLost ? "lease_lost" : String(error)));
    const afterStale = await feedStore.getFeedState();
    const { rows: [staleRun] } = await db.query("SELECT status, error FROM public.feed_runs ORDER BY started_at DESC LIMIT 1");

    assert(stale === "lease_lost" && (await posts()).length === 0, `a gateway that lost the lease queues nothing: ${stale}`);
    assert(afterStale?.leaseOwner === "gateway-new", "and leaves the lease and schedule to the current holder");
    assert(staleRun?.status === "failed" && /lease passed to another worker/.test(staleRun.error ?? ""), `its run says why: ${JSON.stringify(staleRun)}`);

    const runId = await feedStore.startRun();

    await feedStore.insertQuietNotice(runId, "quiet test", "gateway-slow");
    assert((await quietNotices()).length === 0, "a quiet notice needs the lease too");
    assert(!(await feedStore.insertRetroAlert(runId, "fortinet:FG-IR-26-005", "45.33.1.1", "retro test", "gateway-slow")), "so does a retro-hunt alert");
    assert(await feedStore.insertRetroAlert(runId, "fortinet:FG-IR-26-005", "45.33.1.1", "retro test", "gateway-new"), "which the holder can queue");

    console.log("✓ Leases allow one cycle at a time, and the schedule recovers after a crash or restart");
}

async function testDelivery(): Promise<void> {
    await reset();

    const state = world();

    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-005", title: "FortiGate flaw", severity: "critical" })];
    await runFeedCycleIfDue(deps(state));

    const watchSent: string[] = [];
    const feedSent: string[] = [];
    const watchDeliverer: Deliverer = async (text) => (watchSent.push(text), { status: "sent", messageIds: ["w1"] });
    const feedDeliverer: Deliverer = async (text) => (feedSent.push(text), { status: "sent", messageIds: [`f${feedSent.length}`] });

    /* Without a feed deliverer, feed posts are left untouched, not leased. */
    await deliverPending({ owner: "d1", check: undefined as never, deliverer: watchDeliverer, feedDeliverer: null });

    const [waiting] = await posts();

    assert(waiting.delivery_status === "pending" && watchSent.every((text) => !text.includes("FortiGate flaw")), "feed posts never go to the watch channel");

    await deliverPending({ owner: "d1", check: undefined as never, deliverer: watchDeliverer, feedDeliverer });

    const [sent] = await posts();

    assert(feedSent.length === 1 && feedSent[0] === sent.message, "the feed channel receives exactly the saved post");
    assert(sent.delivery_status === "sent" && sent.message_ids[0] === "f1", "the message id is recorded");

    await deliverPending({ owner: "d1", check: undefined as never, deliverer: watchDeliverer, feedDeliverer });
    assert(feedSent.length === 1, "a sent post is not sent again");

    /* A failed send is retried by the outbox, as for watch alerts. */
    state.items.fortinet = [raw({ itemKey: "fortinet:FG-IR-26-006", title: "FortiGate second flaw", severity: "critical" })];
    await makeDue();
    await runFeedCycleIfDue(deps(state));

    const failing: Deliverer = async () => ({ status: "failed", error: "Discord 503", sentBeforeError: false });

    await deliverPending({ owner: "d1", check: undefined as never, deliverer: null, feedDeliverer: failing });

    const { rows: [retry] } = await db.query(
        "SELECT delivery_status, attempts, next_attempt_at, last_error FROM public.watch_events WHERE target = 'fortinet:FG-IR-26-006'",
    );

    assert(retry.delivery_status === "pending" && retry.attempts === 1 && retry.next_attempt_at && /503/.test(retry.last_error), "a failed feed post waits for retry with backoff");

    console.log("✓ Feed posts are delivered only to the feed channel, once, with message ids and retries");
}

/* Hunting queries follow their post, after every post of the cycle, and only for P1/P2. */
async function testHuntingQueries(): Promise<void> {
    await reset();

    const state = world();

    state.kev.add("CVE-2026-7101");
    state.items["cisa-kev"] = [raw({ source: "cisa-kev", itemKey: "kev:CVE-2026-7101", title: "CVE-2026-7101 FortiGate SSL-VPN overflow", cves: ["CVE-2026-7101"], kevListed: true, products: ["Fortinet FortiGate"] })];
    state.items.aws = [raw({ source: "aws", itemKey: "aws:2026-002-aws", title: "Printer driver note", severity: "low" })];

    const result = await runFeedCycleIfDue(deps(state, { hunting: "both" }));

    assert(result?.status === "success" && result.counts.selected === 1, `one post: ${JSON.stringify(result?.counts)}`);

    const { rows } = await db.query("SELECT target, field, message, delivery_status, observed_at FROM public.watch_events WHERE channel = 'feed' ORDER BY observed_at");
    const [post, hunt] = rows;

    assert(rows.length === 2 && post.field === "feed" && hunt.field === "feed_hunt", `the post, then its hunting query: ${rows.map((r) => r.field).join(", ")}`);
    // Compared in the database: the two times can be less than a millisecond apart, below a JavaScript Date's precision.
    const { rows: [order] } = await db.query(
        `SELECT (SELECT observed_at FROM public.watch_events WHERE channel = 'feed' AND field = 'feed_hunt' AND target = $1)
              > (SELECT observed_at FROM public.watch_events WHERE channel = 'feed' AND field = 'feed' AND target = $1) AS after_post`,
        [post.target],
    );
    assert(hunt.target === post.target && order.after_post === true, "the query belongs to the post and is delivered after it");
    assert(hunt.delivery_status === "pending" && hunt.message.includes("```kql") && hunt.message.includes('"CVE-2026-7101"') && hunt.message.includes("DeviceTvmSoftwareVulnerabilities"), "it waits in the outbox, a Defender exposure query for the CVE");

    /* The same cycle again: nothing new, no second query. */
    await makeDue();
    await runFeedCycleIfDue(deps(state, { hunting: "both" }));

    const { rows: [{ n }] } = await db.query("SELECT count(*)::int AS n FROM public.watch_events WHERE channel = 'feed' AND field = 'feed_hunt'");

    assert(n === 1, `no repeat on the next cycle: ${n}`);

    /* Off: posts as before, no queries. */
    await reset();
    await runFeedCycleIfDue(deps(state, { hunting: "off" }));

    const { rows: [{ off }] } = await db.query("SELECT count(*)::int AS off FROM public.watch_events WHERE channel = 'feed' AND field = 'feed_hunt'");

    assert(off === 0, "switched off, no queries are queued");

    console.log("✓ Hunting queries are queued after their P1/P2 post, once, and not when switched off");
}

async function testTools(): Promise<void> {
    const settings = { enabled: true, notifyTarget: "channel:1", intervalHours: 3, sources: ["fortinet"], unknownSources: [], scope: SCOPE, inventory: [], selection: DEFAULT_SELECTION, requestTimeoutMs: 1000, deliveryMode: "direct", quietNotice: true, hunting: "both" } as FeedSettings;

    const stranger = buildFeedTools({ senderIsOwner: false }, settings);
    const denied = JSON.parse((await stranger.status.execute("x", {})).content[0].text);

    assert(denied.error === "owner_only", "feed status is owner only");

    const owner = buildFeedTools({ senderIsOwner: true }, settings);
    const status = JSON.parse((await owner.status.execute("x", {})).content[0].text);

    assert(status.recentRuns.length > 0 && status.state && status.deliveries && Array.isArray(status.recentPosts), "status shows runs, schedule, deliveries, and posts");
    assert(
        Object.keys(status)[0] === "summary" && /last cycle ran at/.test(status.summary) && Array.isArray(status.howToRead),
        `the status starts with a plain summary and reading rules: ${String(status.summary).slice(0, 200)}`,
    );
    assert(
        status.recentPosts.every((post: { title?: string }) => typeof post.title === "string" && post.title.length > 0),
        "recent posts are named by title",
    );
    assert(typeof status.recentRuns[0].durationMs === "number" && "duplicatesSuppressed" in status.recentRuns[0], "each run shows duration and duplicate suppression");

    await db.query("UPDATE public.feed_state SET next_run_at = now() + interval '3 hours' WHERE id = 1");

    const scheduled = JSON.parse((await owner.runNow.execute()).content[0].text);
    const stateRow = await feedStore.getFeedState();

    assert(scheduled.status === "scheduled" && new Date(stateRow!.nextRunAt).getTime() <= Date.now(), "run now makes the next cycle due");

    console.log("✓ Feed tools are owner only and report the operational state");
}

async function main(): Promise<void> {
    try {
        await testFirstCycleAndDedupe();
        await testRestartNeverReposts();
        await testMaterialUpdate();
        await testLimitsAndQueue();
        await testEmptyCycle();
        await testKevDigest();
        await testQuietNotice();
        await testResearchItems();
        await testProviderFailures();
        await testLeasesAndRecovery();
        await testDelivery();
        await testHuntingQueries();
        await testEpss();
        await testTools();

        console.log("Threat feed database tests PASSED");
    } finally {
        await reset().catch(() => undefined);
        await db.end();
    }
}

main().catch((error) => {
    console.error("Threat feed database tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
