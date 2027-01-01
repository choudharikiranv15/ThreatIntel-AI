import { createHmac, randomBytes } from "node:crypto";

import { ipv4Range, ipv6Scope, isPublicIpv4, mappedIpv4, parseIndicator } from "../lookup/indicator.js";

/*
 * PII redaction for everything sent to the AI provider.
 *
 * Personal and internal details are replaced with stable placeholders such as
 * PII_USER_3f9a1c07: the same value always gets the same placeholder (keyed by
 * a secret that never leaves this process), so the model can still reason
 * about "the same user" or "the same host". Public indicators (external IPs,
 * domains, hashes) are left alone so they can still be investigated.
 * Secrets are removed outright and never restored.
 *
 * Placeholders are turned back into the real values only in replies posted to
 * the chat the data came from; the provider never sees the originals.
 */

export type PiiKind = "EMAILUSER" | "USER" | "HOST" | "IP" | "PHONE" | "NAME";

export type RedactionStats = Partial<Record<PiiKind | "SECRET", number>>;

const MAX_ENTRIES = 20_000;
/* Conversations remembered for restoring, and placeholders per conversation. */
const MAX_SCOPED_SESSIONS = 1_000;
const MAX_SCOPED_TOKENS = 5_000;
const SECRET_MARK = "[REDACTED-SECRET]";

export const PLACEHOLDER = /\bPII_(?:EMAILUSER|USER|HOST|IP|PHONE|NAME)_[0-9a-f]{8}\b/g;

/* Path segments that look like DOMAIN\ but are folders, not accounts. */
const NOT_DOMAINS = new Set(["windows", "system32", "syswow64", "appdata", "local", "roaming", "temp", "programdata", "microsoft", "drivers", "etc", "software", "system", "currentcontrolset", "services", "hklm", "hkcu", "hkey_local_machine", "hkey_current_user", "c", "d", "e"]);

/* "From: Jane Doe <jane@example.com>" and the other address headers. */
const ADDRESS_HEADER = /^((?:From|To|Cc|Bcc|Reply-To|Sender|Delivered-To|Resent-From|Resent-To)\s*:\s*)("?)([^"<\n]{1,80}?)\2\s*</gim;

/* Internal DNS suffixes. */
const INTERNAL_HOST = /\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:corp|local|localdomain|internal|intranet|lan|home|private|ad|domain)\b/gi;

/*
 * Field labels, as they appear in logs (user=, User:), JSON ("userPrincipalName": "…",
 * also escaped inside a JSON string) and Windows event XML (<Data Name="TargetUserName">).
 * Matching is case-insensitive, so user_?name also covers userName and UserName.
 */
const SECRET_LABELS = String.raw`password|passwd|pwd|pass|passphrase|passcode|pin|secret|client_?secret|secret_?key|private_?key|api_?key|apikey|access_?key|auth_?token|access_?token|refresh_?token|id_?token|token|session_?id|cookie`;
const USER_LABELS = String.raw`user(?:name)?|user_?id|user_?principal_?name|upn|account(?:_?name)?|target_?user(?:_?name)?|subject_?user(?:_?name)?|initiating_?user(?:_?name)?|sam_?account_?name|logon_?name|login|actor|initiated_?by|caller|src_?user|dst_?user|employee(?:_?name)?|full_?name|display_?name|owner`;
const HOST_LABELS = String.raw`host(?:_?name)?|computer(?:_?name)?|device(?:_?name)?|workstation(?:_?name)?|machine(?:_?name)?|endpoint(?:_?name)?|src_?host|dst_?host|client_?name|agent_?name|fqdn`;

/* After a label: the closing quote of a quoted key (maybe escaped), then ":" or "=". */
const SEP = String.raw`((?:\\?["'])?\s*[:=]\s*)`;
/* A quoted value, also with escaped quotes inside a JSON string. */
const QUOTED = (max: string) => String.raw`\\"[^"\n\\]${max}\\"|"[^"\n]${max}"|'[^'\n]${max}'`;

// A second capitalised word (case-sensitive) is a surname ("User: Jane Doe"), unless it is the next field's label ("user=jdoe Host=ws01").
const USER_FIELD = new RegExp(String.raw`\b(${USER_LABELS})${SEP}(${QUOTED("{1,80}")}|[^\s"',;|&<>]{1,80}(?: (?-i:[A-Z])[A-Za-z'-]{1,30}(?![A-Za-z'-])(?!\s*[:=]))?)`, "gi");
const HOST_FIELD = new RegExp(String.raw`\b(${HOST_LABELS})${SEP}(${QUOTED("{1,80}")}|[^\s"',;|&<>]{1,80})`, "gi");

/* Windows event XML and plain XML elements: <Data Name="TargetUserName">jdoe</Data>, <password>x</password>. */
const XML_DATA_FIELD = /(<Data\s+Name\s*=\s*["']([A-Za-z_]{1,40})["']\s*>)([^<\n]{1,200})(<\/Data>)/gi;
const XML_ELEMENT_FIELD = /(<([A-Za-z_]{1,40})>)([^<\n]{1,200})(<\/\2>)/gi;

const anchored = (labels: string) => new RegExp(`^(?:${labels})$`, "i");
const SECRET_KEY = anchored(SECRET_LABELS);
const USER_KEY = anchored(USER_LABELS);
const HOST_KEY = anchored(HOST_LABELS);

/** What a field name holds: a secret, a person's account, a host, or none of these. */
export function fieldKind(name: string): "SECRET" | "USER" | "HOST" | null {
    return SECRET_KEY.test(name) ? "SECRET" : USER_KEY.test(name) ? "USER" : HOST_KEY.test(name) ? "HOST" : null;
}
// DOMAIN\user, and Users\jdoe inside a path; folder names are excluded by NOT_DOMAINS.
const DOMAIN_ACCOUNT = /\b([A-Za-z][A-Za-z0-9_-]{0,14})\\([A-Za-z0-9._$-]{1,64})(?![A-Za-z0-9._$-])/g;
// No "=" in the local part: "smtp.mailfrom=billing@x.com" keeps its label.
const EMAIL = /\b([A-Za-z0-9._%+'-]{1,64})@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})\b/g;
const IPV4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g;
const ONE_IPV4 = new RegExp(`^${IPV4.source}$`);
/* IPv6 candidates; only those the parser confirms as private are replaced. */
const IPV6 = /(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?:%[0-9A-Za-z_.-]{1,32})?(?![0-9A-Fa-f:]|\.\d)/g;
const PHONE_INTL = /(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?![\w])/g;
const PHONE_FIELD = /\b(phone|mobile|tel|telephone|cell|contact_?number)(\s*[:=]?\s*)(\+?[\d][\d\s().-]{7,18}\d)/gi;

const SECRETS: RegExp[] = [
    new RegExp(String.raw`\b(${SECRET_LABELS})${SEP}(${QUOTED("*")}|[^\s"',;&]+)`, "gi"),
    /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g,
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
    /\bsk-(?:or-v1-|ant-|proj-)?[A-Za-z0-9_-]{24,}/g,
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
    /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
    /\b[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}\b/g,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
];

function unquote(value: string): { inner: string; wrap: (s: string) => string } {
    if (value.length >= 4 && value.startsWith('\\"') && value.endsWith('\\"')) {
        return { inner: value.slice(2, -2), wrap: (s) => `\\"${s}\\"` };
    }

    const q = value[0];

    return (q === '"' || q === "'") && value.endsWith(q)
        ? { inner: value.slice(1, -1), wrap: (s) => `${q}${s}${q}` }
        : { inner: value, wrap: (s) => s };
}

/*
 * Built-in and default service accounts: they belong to no person, and an
 * analyst needs them as they are ("USER=root" in a sudo line, QA 2026-12-10).
 */
const SYSTEM_ACCOUNTS = /^(?:root|admin|administrator|guest|nobody|daemon|bin|sys|www-data|apache|nginx|ubuntu|ec2-user|centos|debian|fedora|azureuser|ssm-user|oracle|postgres|mysql|test|user|anonymous logon|local system|defaultaccount|wdagutilityaccount|krbtgt)$/i;

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export class Redactor {
    private readonly key: Buffer;
    private readonly originals = new Map<string, string>();
    /* The placeholders each conversation's own input produced: the only ones its replies get back. */
    private readonly scopes = new Map<string, Set<string>>();
    /* While noting a conversation: the placeholders its own values produced. */
    private minting: Set<string> | null = null;
    private terms: RegExp | null = null;

    constructor(options: { terms?: string[]; key?: Buffer } = {}) {
        this.key = options.key ?? randomBytes(32);
        this.setTerms(options.terms ?? []);
    }

    /** Replaces the configured names; placeholders already issued stay valid. */
    setTerms(list: string[]): void {
        const terms = list.map((t) => t.trim()).filter((t) => t.length >= 3);

        this.terms = terms.length ? new RegExp(`\\b(?:${terms.sort((a, b) => b.length - a.length).map(escapeRe).join("|")})\\b`, "gi") : null;
    }

    /** Placeholders in a text that this redactor did not issue. */
    unknownPlaceholders(text: string): number {
        return (text.match(PLACEHOLDER) ?? []).filter((token) => !this.originals.has(token)).length;
    }

    /** The placeholder for a value; the same value always gets the same one. */
    placeholder(kind: PiiKind, value: string): string {
        const normalised = kind === "NAME" || kind === "USER" || kind === "HOST" || kind === "EMAILUSER" ? value.toLowerCase() : value;
        const token = `PII_${kind}_${createHmac("sha256", this.key).update(`${kind}:${normalised}`).digest("hex").slice(0, 8)}`;

        if (!this.originals.has(token)) {
            if (this.originals.size >= MAX_ENTRIES) {
                this.originals.delete(this.originals.keys().next().value as string);
            }

            this.originals.set(token, value);
        }

        this.minting?.add(token);
        return token;
    }

    /**
     * The placeholders issued for real values while fn runs. A placeholder that
     * was already in the text is not one of them: typing or pasting one is not
     * supplying its value.
     */
    mintedBy(fn: () => unknown): Set<string> {
        const outer = this.minting;
        const minted = new Set<string>();

        this.minting = minted;
        try {
            fn();
        } finally {
            this.minting = outer;
        }

        minted.forEach((token) => outer?.add(token));
        return minted;
    }

    redact(text: string, stats: RedactionStats = {}): string {
        if (!text) return text;

        const count = (kind: PiiKind | "SECRET") => (stats[kind] = (stats[kind] ?? 0) + 1);
        const isToken = (s: string) => /^PII_[A-Z]+_[0-9a-f]{8}$/.test(s);
        let out = text;

        /* 1. Secrets go first and never come back. */
        for (const pattern of SECRETS) {
            out = out.replace(pattern, (match, label?: string, sep?: string, value?: string) => {
                // sudo and shell logs: PWD=/home/ubuntu is the working directory, not a password (QA 2026-12-10).
                if (typeof label === "string" && /^pwd$/i.test(label) && typeof value === "string" && /^(?:\\?["'])?(?:\/|~|[A-Za-z]:\\)/.test(value)) return match;
                count("SECRET");
                // The value's quotes stay, so JSON stays JSON.
                return typeof sep === "string" && typeof label === "string" && typeof value === "string" && !/^(Bearer|Basic)$/.test(label) ? `${label}${sep}${unquote(value).wrap(SECRET_MARK)}` : SECRET_MARK;
            });
        }

        /* 2. Named people and other configured terms. */
        if (this.terms) {
            out = out.replace(this.terms, (match) => (count("NAME"), this.placeholder("NAME", match)));
        }

        /* 3a. Display names in address headers: "Jane Doe <jane@example.com>". */
        out = out.replace(ADDRESS_HEADER, (match, head: string, quote: string, display: string) => {
            const name = display.trim();

            if (!name || name.includes("@") || /^PII_/.test(name)) return match;
            count("NAME");
            return `${head}${quote}${this.placeholder("NAME", name)}${quote} <`;
        });

        /* 3b. Email addresses: the person goes, the domain stays (it is often the indicator). */
        out = out.replace(EMAIL, (match, local: string, domain: string) => {
            if (isToken(local)) return match;
            count("EMAILUSER");
            return `${this.placeholder("EMAILUSER", local)}@${domain}`;
        });

        /* 4. DOMAIN\user accounts and user paths (C:\Users\jdoe). */
        out = out.replace(DOMAIN_ACCOUNT, (match, domain: string, user: string) => {
            if (NOT_DOMAINS.has(domain.toLowerCase()) || isToken(user) || user.includes(".exe") || /^(public|default|all users|administrator)$/i.test(user)) return match;
            count("USER");
            return `${domain}\\${this.placeholder("USER", user)}`;
        });

        /* 5. Username and hostname fields in logs, alerts, JSON and event XML. */
        out = out.replace(USER_FIELD, (match, label: string, sep: string, value: string) => {
            const { inner, wrap } = unquote(value);
            const token = this.fieldValue("USER", inner, stats);

            return token === null ? match : `${label}${sep}${wrap(token)}`;
        });

        out = out.replace(HOST_FIELD, (match, label: string, sep: string, value: string) => {
            const { inner, wrap } = unquote(value);
            const token = this.fieldValue("HOST", inner, stats);

            return token === null ? match : `${label}${sep}${wrap(token)}`;
        });

        const xmlField = (match: string, open: string, name: string, value: string, close: string) => {
            const kind = fieldKind(name);

            if (kind === null) return match;
            const token = this.fieldValue(kind, value.trim(), stats);

            return token === null ? match : `${open}${token}${close}`;
        };

        out = out.replace(XML_DATA_FIELD, xmlField);
        out = out.replace(XML_ELEMENT_FIELD, xmlField);

        /* 6. Internal DNS names anywhere. */
        out = out.replace(INTERNAL_HOST, (match) => (/^PII_/.test(match) ? match : (count("HOST"), this.placeholder("HOST", match))));

        /* 7. Private addresses: the network layout. Public ones are indicators and stay. */
        out = out.replace(IPV4, (match) => {
            if (isPublicIpv4(match) || /^(127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|255\.255\.255\.255)$/.test(match)) return match;
            // Documentation and benchmarking ranges belong to no network: the model needs them to name them (QA 2026-12-10).
            if (/^(?:documentation|benchmarking)$/.test(ipv4Range(match)?.kind ?? "")) return match;
            count("IP");
            return this.placeholder("IP", match);
        });

        /* 7b. Private IPv6 (unique local, link-local), with any zone id; also IPv4-mapped private addresses. */
        out = out.replace(IPV6, (match) => {
            const address = match.replace(/%.*$/, "");
            const scope = ipv6Scope(address);
            const mapped = scope === "reserved" ? mappedIpv4(address) : null;

            if (scope !== "private" && !(mapped && !isPublicIpv4(mapped))) return match;
            count("IP");
            return this.placeholder("IP", match);
        });

        /* 8. Phone numbers. */
        out = out.replace(PHONE_FIELD, (_match, label: string, sep: string, value: string) => (count("PHONE"), `${label}${sep}${this.placeholder("PHONE", value)}`));
        out = out.replace(PHONE_INTL, (match) => (count("PHONE"), this.placeholder("PHONE", match)));

        return out;
    }

    /**
     * The replacement for a field's value, given what the field holds; null when
     * the value stays (empty, already a placeholder, a built-in account, a public
     * indicator in a host field, or a private address, which the address rules handle).
     */
    fieldValue(kind: "SECRET" | "USER" | "HOST", inner: string, stats: RedactionStats = {}): string | null {
        const count = (k: PiiKind | "SECRET") => (stats[k] = (stats[k] ?? 0) + 1);

        if (!inner || /^PII_/.test(inner) || inner === SECRET_MARK) return null;

        if (kind === "SECRET") {
            count("SECRET");
            return SECRET_MARK;
        }

        if (kind === "USER") {
            if (inner.includes("@") || /^(n\/a|null|none|-|system|local service|network service)$/i.test(inner) || SYSTEM_ACCOUNTS.test(inner)) return null;
            count("USER");
            return this.placeholder("USER", inner);
        }

        // A public IP or public domain in a host field is an indicator, not a person's machine.
        const parsed = parseIndicator(inner);

        if (!("error" in parsed) && (parsed.type === "ipv4" || parsed.type === "ipv6" || parsed.type === "domain")) return null;
        if (ONE_IPV4.test(inner) || ipv6Scope(inner.replace(/%.*$/, "")) !== null) return null;
        count("HOST");
        return this.placeholder("HOST", inner);
    }

    /** Puts the real values back, for a reply posted where the data came from. */
    restore(text: string): string {
        return text ? text.replace(PLACEHOLDER, (token) => this.originals.get(token) ?? token) : text;
    }

    /** Records placeholders as this conversation's own: its messages, attachments or tool results held the values. */
    addToScope(sessionKey: string, tokens: Iterable<string>): void {
        let scope = this.scopes.get(sessionKey);

        if (scope) {
            this.scopes.delete(sessionKey);
        } else {
            scope = new Set();
            if (this.scopes.size >= MAX_SCOPED_SESSIONS) this.scopes.delete(this.scopes.keys().next().value as string);
        }

        this.scopes.set(sessionKey, scope);

        for (const token of tokens) {
            scope.delete(token);
            scope.add(token);
            if (scope.size > MAX_SCOPED_TOKENS) scope.delete(scope.values().next().value as string);
        }
    }

    /**
     * Puts back only the values this conversation supplied itself. A placeholder
     * from another conversation, or with no conversation named, stays as it is,
     * so one chat can never turn a placeholder into another chat's value.
     */
    restoreIn(text: string, sessionKey: string | undefined): { text: string; withheld: number } {
        if (!text) return { text, withheld: 0 };

        const scope = sessionKey ? this.scopes.get(sessionKey) : undefined;
        let withheld = 0;
        const out = text.replace(PLACEHOLDER, (token) => {
            const original = this.originals.get(token);

            if (original === undefined) return token;
            if (!scope?.has(token)) {
                withheld += 1;
                return token;
            }

            return original;
        });

        return { text: out, withheld };
    }
}

/* ------------------------- Chat-completion bodies ------------------------- */

const SKIP_KEYS = new Set(["role", "tool_call_id", "id", "type", "name", "model"]);

/* Request settings that carry no conversation; every other top-level field is redacted. */
const SETTINGS_KEYS = new Set([
    "model", "models", "tools", "tool_choice", "parallel_tool_calls", "temperature", "top_p", "top_k", "max_tokens",
    "max_completion_tokens", "max_output_tokens", "stream", "stream_options", "response_format", "reasoning",
    "reasoning_effort", "include_reasoning", "seed", "stop", "n", "frequency_penalty", "presence_penalty",
    "repetition_penalty", "logprobs", "top_logprobs", "logit_bias", "provider", "transforms", "route", "usage",
]);

function redactValue(value: unknown, redactor: Redactor, stats: RedactionStats, key?: string): unknown {
    // A field named for a secret, an account or a host: its value goes, whatever it looks like.
    const kind = key && !SKIP_KEYS.has(key) ? fieldKind(key) : null;

    if (kind === "SECRET" && (typeof value === "string" || typeof value === "number") && value !== "") {
        return redactor.fieldValue("SECRET", String(value), stats) ?? value;
    }

    if (typeof value === "string") {
        if (key && SKIP_KEYS.has(key)) return value;

        if (kind === "USER" || kind === "HOST") {
            const token = redactor.fieldValue(kind, value, stats);

            if (token !== null) return token;
        }

        // Tool-call arguments are JSON text: redact the values inside, where line breaks are real.
        if (key === "arguments") {
            try {
                return JSON.stringify(redactValue(JSON.parse(value), redactor, stats));
            } catch {
                return redactor.redact(value, stats);
            }
        }

        return redactor.redact(value, stats);
    }

    if (Array.isArray(value)) {
        return value.map((item) => redactValue(item, redactor, stats));
    }

    if (value && typeof value === "object") {
        return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactValue(v, redactor, stats, k)]));
    }

    return value;
}

/**
 * Notes the placeholders a conversation's own content produces (any shape:
 * text, messages, tool results), so its replies may get those values back.
 * Only placeholders issued for real values in that content count: one that
 * arrives as text (typed, pasted, or left in the history by a reply that
 * withheld it) unlocks nothing (retest 2027-01-01, F03-F04).
 */
export function noteConversation(redactor: Redactor, sessionKey: string | undefined, content: unknown): void {
    if (!sessionKey || content === undefined || content === null) return;

    const minted = redactor.mintedBy(() => (typeof content === "string" ? redactor.redact(content) : redactValue(content, redactor, {})));

    if (minted.size > 0) redactor.addToScope(sessionKey, minted);
}

/**
 * Redacts a model request body: every message (system, user, assistant, tool),
 * including tool-call arguments, and every other field that is not a known
 * setting, so a request format with its conversation under another name
 * (Gemini's contents, for one) is still redacted. Tool definitions, the model
 * and sampling settings are left as they are.
 */
export function redactRequestBody(body: Record<string, unknown>, redactor: Redactor): { body: Record<string, unknown>; stats: RedactionStats } {
    const stats: RedactionStats = {};
    const out: Record<string, unknown> = { ...body };

    for (const field of Object.keys(out)) {
        if (!SETTINGS_KEYS.has(field)) {
            out[field] = redactValue(out[field], redactor, stats, field);
        }
    }

    return { body: out, stats };
}
