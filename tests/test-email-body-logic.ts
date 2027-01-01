/*
 * Whole email messages, offline: links (query strings removed, Safe Links
 * unwrapped), link text that names another site, attachment hashes that are
 * exact or absent (never wrong), risky file names, the attached-file capture
 * from OpenClaw's prompt, and the tool end to end with its triage.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { bodyStatement } from "../src/email/body.js";
import { attachedMessage, attachedMessages, captureAttachedMessage, clearAttachedForTesting } from "../src/email/attached.js";
import { parseMessageBody, parseParams, riskOf, shareableUrl } from "../src/email/message.js";
import { buildHeaderTool, emailToolSettings, registerAttachedEmailCapture } from "../src/email/tool.js";
import type { Indicator } from "../src/lookup/indicator.js";
import type { LookupSourceId, SourceResult } from "../src/lookup/sources.js";
import { caseNote, clearCaseEvidenceForTesting } from "../src/memory/case-note.js";
import { MAX_TOOL_RESULT_CHARS } from "../src/tool-result.js";
import { registerAnswerGate } from "../src/verification/answer-gate.js";
import { withReservation } from "./fake-lookup-store.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const headers = fs.readFileSync(path.join(process.cwd(), "tests/fixtures", "email", "phish.txt"), "utf8")
    .replace(/\r\n?/g, "\n").trimEnd()
    .replace(/^Content-Type: .*$/m, 'Content-Type: multipart/mixed; boundary="outer"');

const payloadBytes = Buffer.from("MZ\u0090\u0000 not really a program, but bytes all the same\n".repeat(40), "latin1");
const sha = createHash("sha256").update(payloadBytes).digest("hex");
const base64 = payloadBytes.toString("base64").replace(/.{76}/g, "$&\n");

const html = [
    "<p>Your account is limited. <a class=\"btn\" href=\"https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil-login.top%2Fverify%3Fuser%3Dvictim.one%2540example.org&amp;data=05\">https://www.paypal.com/signin</a></p>",
    "<p><a href='https://paypa1-secure.com/help'>Help centre</a> <a href=\"mailto:x@example.org\">mail</a></p>",
    "<img src=\"https://tracker.example.net/pixel.gif?id=victim.two\">",
].join("\n");

function message(attachmentBody = base64, close = true): string {
    return [
        headers,
        "",
        "This is a multi-part message.",
        "--outer",
        "Content-Type: multipart/alternative; boundary=\"inner\"",
        "",
        "--inner",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        "Verify now: https://paypa1-secure.com/account/verify?token=abc123&email=3Dvictim.one@example.org.",
        "Profile: https://paypa1-secure.com/u/victim.one@example.org/settings",
        "--inner",
        "Content-Type: text/html; charset=utf-8",
        "Content-Transfer-Encoding: base64",
        "",
        Buffer.from(html, "utf8").toString("base64").replace(/.{76}/g, "$&\n"),
        "--inner--",
        "--outer",
        "Content-Type: text/plain; name=\"notes.txt\"",
        "Content-Disposition: attachment; filename=\"notes.txt\"",
        "Content-Transfer-Encoding: quoted-printable",
        "",
        "plain notes=0A",
        "--outer",
        "Content-Type: message/rfc822",
        "",
        "From: someone@forwarded.example",
        "Subject: inner",
        "",
        "Forwarded link https://second-stage.example.org/x?y=1",
        "--outer",
        "Content-Type: application/octet-stream; name*=utf-8''invoice%2Epdf%2Eexe",
        "Content-Disposition: attachment",
        "Content-Transfer-Encoding: base64",
        "",
        attachmentBody,
        ...(close ? ["--outer--", ""] : []),
    ].join("\r\n");
}

const make = (source: LookupSourceId, status: SourceResult["status"], facts: Record<string, unknown> | null = null): SourceResult => ({
    source, status, checkedAt: "2026-11-22T10:00:00.000Z", reference: status === "success" ? `https://example.test/${source}` : null, facts, error: null,
});

function testParsing(): void {
    /* Content-Type parameters, including RFC 2231. */
    assert(parseParams('multipart/mixed; boundary="a;b"; charset=utf-8').params.boundary === "a;b", "quoted parameters may contain semicolons");
    assert(parseParams("application/x; name*=utf-8''r%C3%A9sum%C3%A9.pdf").params.name === "résumé.pdf", "RFC 2231 names are decoded");

    /* Links: query, fragment, credentials and addresses removed; Safe Links unwrapped. */
    assert(shareableUrl("https://user:pw@evil.top/a/b?c=d#e") === "https://evil.top/a/b", "a link keeps only scheme, host and path");
    assert(shareableUrl("https://evil.top/u/victim@example.org") === "https://evil.top/u/", "a path naming an address is cut before the address");
    /* Retest 2027-01-01 (F13): encoded addresses and tokens in a link's path. */
    assert(shareableUrl("https://evil.top/u/victim%40example.org/x") === "https://evil.top/u/", "a percent-encoded address is cut");
    assert(shareableUrl("https://evil.top/u/victim%2540example.org") === "https://evil.top/u/", "so is a double-encoded one");
    assert(shareableUrl("https://evil.top/u/victim＠example.org") === "https://evil.top/u/", "and one with a full-width at sign");
    assert(shareableUrl(`https://evil.top/t/${Buffer.from("victim@example.org").toString("base64")}`) === "https://evil.top/t/", "and one in base64");
    assert(shareableUrl("https://evil.top/reset/9f8c2a7e-1b3d-4c5e-8f9a-0b1c2d3e4f50/confirm") === "https://evil.top/reset/", "a UUID and everything after it are cut");
    assert(shareableUrl("https://evil.top/s/aB3dE5fG7hJ9kL1mN2pQr4") === "https://evil.top/s/", "a random token is cut");
    assert(shareableUrl("https://evil.top/wp-admin/css/2024-12-31-report-final-v2/login.php") === "https://evil.top/wp-admin/css/2024-12-31-report-final-v2/login.php", "an ordinary path is kept whole");
    assert(shareableUrl("javascript:alert(1)") === null && shareableUrl("not a url") === null, "only web links are kept");

    const body = parseMessageBody(message(), true);
    const dump = JSON.stringify(body);

    assert(body.urls.includes("https://evil-login.top/verify"), `Safe Links are unwrapped to the real destination: ${body.urls.join(" ")}`);
    assert(body.urls.includes("https://paypa1-secure.com/account/verify") && body.urls.includes("https://paypa1-secure.com/help"), "plain-text and HTML links are both found");
    assert(body.urls.includes("https://second-stage.example.org/x"), "links in a forwarded message are found");
    assert(!body.urls.some((u) => u.startsWith("mailto")), "mail links are not web links");
    assert(!/victim|token|abc123/.test(dump), "no recipient address or token survives into the result");
    assert(body.linkMismatches.some((m) => m.shown === "www.paypal.com" && m.target === "evil-login.top"), "link text naming PayPal while going elsewhere is a finding");
    assert(!body.linkMismatches.some((m) => m.target === "paypa1-secure.com"), "link text without a domain is not a mismatch");

    /* Attachments: an exact hash, or none with the reason. */
    const exe = body.attachments[0];

    assert(exe.name === "invoice.pdf.exe" && exe.sha256 === sha && exe.size === payloadBytes.length, `the base64 attachment's hash is exact: ${JSON.stringify(exe)}`);
    assert(exe.risky?.startsWith("double extension"), "a .pdf.exe is a double extension, and listed first");

    const notes = body.attachments.find((a) => a.name === "notes.txt")!;

    assert(notes.sha256 === null && /cannot be hashed exactly/.test(notes.notHashed ?? ""), "a quoted-printable attachment is listed without a hash");
    assert(!body.truncated && !body.tooLarge, "a complete message is not truncated");

    /* A message cut short: the last attachment gets no hash. */
    const cut = parseMessageBody(message(base64.slice(0, 200), false), true);

    assert(cut.truncated && cut.tooLarge && cut.attachments[0].sha256 === null && /cut short/.test(cut.attachments[0].notHashed ?? ""), "an attachment cut short is never hashed");

    /* Damaged base64. */
    const damaged = parseMessageBody(message(`${base64.slice(0, 100)}!!!${base64.slice(100)}`), true);

    assert(damaged.attachments[0].sha256 === null && /damaged/.test(damaged.attachments[0].notHashed ?? ""), "damaged base64 is never hashed");

    /* Text relayed by the model: no hashes at all. */
    const relayed = parseMessageBody(message(), false);

    assert(relayed.attachments.every((a) => a.sha256 === null && /attached \.eml/.test(a.notHashed ?? "")), "text relayed in chat never yields hashes");

    /* Names. */
    assert(riskOf("invoice‮fdp.exe")?.includes("hidden direction"), "right-to-left override tricks are named");
    assert(riskOf("report.pdf") === undefined && riskOf("macro.docm") !== undefined && riskOf("mail.html") !== undefined, "documents pass; macro and HTML files are risky");

    console.log("✓ Body links and attachments are read exactly, privately, and conservatively");
}

function wrapped(text: string, name = "suspicious.eml"): string {
    return [
        "<@1538> please check the attached",
        "",
        `<file name="${name}" mime="text/plain">`,
        "\nSECURITY NOTICE: The following content is from an EXTERNAL, UNTRUSTED source (e.g., email, webhook).\n\n<<<EXTERNAL_UNTRUSTED_CONTENT id=\"a1b2c3d4e5f60718\">>>",
        "Source: External",
        "---",
        text,
        "<<<END_EXTERNAL_UNTRUSTED_CONTENT id=\"a1b2c3d4e5f60718\">>>",
        "</file>",
    ].join("\n");
}

async function testCaptureAndTool(): Promise<void> {
    clearAttachedForTesting();
    clearCaseEvidenceForTesting();

    const eml = message();

    /* Capture from the prompt as OpenClaw builds it. */
    assert(attachedMessages(wrapped(eml))[0]?.text === eml, "the attached message is recovered exactly from its wrapper");
    assert(attachedMessages(wrapped("a,b,c\n1,2,3", "data.csv")).length === 0, "other attached files are ignored");
    assert(captureAttachedMessage("s1", "no files here") === null, "a prompt without files captures nothing");

    const hooks = new Map<string, (event: { prompt: string }, context: { sessionKey?: string }) => unknown>();

    registerAttachedEmailCapture({ on: (name, handler) => hooks.set(name, handler) });

    const hint = hooks.get("before_prompt_build")!({ prompt: wrapped(eml) }, { sessionKey: "s1" }) as { appendContext?: string };

    assert(/attachedMessage=true/.test(hint?.appendContext ?? "") && !/suspicious\.eml/.test(hint?.appendContext ?? ""), "the model is told to use the attachment; the sender-chosen name is not echoed");
    assert(attachedMessage("s1")?.text === eml && attachedMessage("s2") === null, "each conversation sees only its own attachment");
    assert(attachedMessage("s1", Date.now() + 31 * 60 * 1000) === null, "an attachment expires after 30 minutes");

    /* The tool, end to end. */
    const sent: string[] = [];
    const lookupDeps = {
        fetchSource: async (source: LookupSourceId, indicator: Indicator) => {
            sent.push(indicator.value);
            return source === "virustotal" && (indicator.value === sha || indicator.value.includes("evil-login.top"))
                ? make(source, "success", { malicious: 41, suspicious: 0, engines: 70, threatLabel: "trojan.agent" })
                : make(source, "observed_absence");
        },
        store: withReservation({ cachedResult: async () => null, callsToday: async () => 0, lookupsLastHour: async () => 0, recordLookup: async () => undefined }),
        history: async () => null,
    };
    const settings = { ...emailToolSettings({ virustotalApiKey: "k", otxApiKey: "k", headerDnsChecks: false }), dnsChecks: false };
    const store = { cachedMailCheck: async () => null, mailCallsToday: async () => 0, analysesLastHour: async () => 0, recordMailChecks: async () => undefined };
    const tool = buildHeaderTool({ requesterSenderId: "u1", sessionKey: "s1" }, settings, { store }, lookupDeps);
    const output = await tool.execute("x", { attachedMessage: true });
    const result = JSON.parse(output.content[0].text);

    assert(output.content[0].text.length <= MAX_TOOL_RESULT_CHARS, "the result fits the tool size limit");
    assert(result.kind === "email_headers" && result.body?.source === "attached file", `the header analysis carries the body: ${output.content[0].text.slice(0, 300)}`);
    assert(result.body.attachments[0].sha256 === sha, "the attachment hash from the original file");
    assert(result.body.triage?.lookFirst?.includes(sha) && result.body.triage.lookFirst.some((v: string) => v.includes("evil-login.top")), `flagged links and hashes come first: ${JSON.stringify(result.body.triage?.lookFirst)}`);
    assert(/link text names one site/.test(result.statement) && /double extension/.test(result.statement), "the statement names the high-risk body signs");
    assert(!sent.some((v) => /victim|token|abc123/.test(v)), `nothing sent to a service carries a recipient or token: ${sent.join(" ")}`);
    assert(!/victim\./.test(output.content[0].text), "recipients never appear in the result");

    /* Its lookups reach the answer check and the case note. */
    const gate = new Map<string, (event: unknown, context: unknown) => unknown>();

    registerAnswerGate({ logger: { warn: () => undefined }, on: (name: string, h: (e: unknown, c: unknown) => unknown) => gate.set(name, h) } as never);
    gate.get("after_tool_call")!({ toolName: "threatintel_analyze_email_headers", result: { details: output.details } }, { sessionKey: "s1" });

    const note = caseNote("s1") ?? "";

    assert(note.includes(sha) && note.includes("Email analysis"), "the case note lists the attachment hash and the email");
    assert(/Attachment `invoice\.pdf\.exe`: SHA-256 `[0-9a-f]{64}`; double extension/.test(note) && note.includes("www.paypal.com -> evil-login.top"), `the email line lists attachments and link mismatches: ${note}`);

    /* No attachment: said plainly. */
    const none = JSON.parse((await buildHeaderTool({ requesterSenderId: "u1", sessionKey: "s9" }, settings, { store }, lookupDeps).execute("x", {})).content[0].text);

    assert(none.error === "no_attached_message", "asking for an attachment that is not there explains what to do");

    /* Headers only still work as before; the whole message pasted gives links but no hashes. */
    const only = JSON.parse((await tool.execute("x", { headers })).content[0].text);

    assert(only.kind === "email_headers" && only.body === undefined, "a header block alone gives the header analysis only");

    const pasted = JSON.parse((await tool.execute("x", { headers: eml })).content[0].text);

    assert(pasted.body?.source === "pasted text" && pasted.body.attachments.every((a: { sha256: unknown }) => a.sha256 === null), "a pasted whole message gives links but never hashes");

    /* Body checks can be turned off. */
    const off = buildHeaderTool({ requesterSenderId: "u1", sessionKey: "s1" }, { ...settings, bodyChecks: false }, { store }, lookupDeps);

    sent.length = 0;
    const quiet = JSON.parse((await off.execute("x", { attachedMessage: true })).content[0].text);

    assert(sent.length === 0 && quiet.body.triage === null && quiet.body.attachments[0].sha256 === sha, "with body checks off nothing is sent, and the hashes are still given");

    console.log("✓ An attached email is read from the original file, and its links and attachments are checked");
}

/* Parts past the nesting or part limits are counted and stated, never dropped silently (audit P1-L). */
function testUnreadParts(): void {
    const nest = (depth: number): string => depth === 0
        ? 'Content-Type: text/html\n\n<a href="https://deep.example/login">Sign in</a>\n'
        : `Content-Type: multipart/mixed; boundary="b${depth}"\n\n--b${depth}\n${nest(depth - 1)}--b${depth}--\n`;
    const message = (depth: number) => `From: a@sender.example\nSubject: nested\n${nest(depth)}`;

    const shallow = parseMessageBody(message(3), false);
    assert(shallow.urls.includes("https://deep.example/login") && shallow.unreadParts === 0, `a link three levels down is read: ${JSON.stringify(shallow)}`);

    const deep = parseMessageBody(message(9), false);
    assert(!deep.urls.includes("https://deep.example/login") && deep.unreadParts > 0, `a link nested past the limit is counted as unread: ${JSON.stringify(deep)}`);
    // Retest 2027-01-01 (M06): a message read in part is marked truncated, for the right reason.
    assert(deep.truncated && !deep.tooLarge, "it is marked truncated, but not as a message that did not arrive");

    const statement = bodyStatement({ source: "pasted text", ...deep, triage: null });
    assert(/part\(s\) of the message were not read \(nested more than 6 levels deep/.test(statement) && !/too large|did not arrive/.test(statement), `the body statement says so, and gives no other reason: ${statement}`);
    assert(!parseMessageBody(message(3), false).truncated, "a message read whole is not truncated");

    console.log("✓ Parts nested too deep are counted and stated, not dropped silently");
}

async function main(): Promise<void> {
    testParsing();
    testUnreadParts();
    await testCaptureAndTool();
    console.log("Email body logic tests PASSED");
}

main().catch((error) => {
    console.error("Email body logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
