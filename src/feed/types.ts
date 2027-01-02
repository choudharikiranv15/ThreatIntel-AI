/*
 * Shared shapes for the threat feed. Raw items come from sources unchanged in
 * meaning; evaluation adds priority; selection decides what is posted.
 */

export type FeedSourceId =
    | "cisa-kev"
    | "cisa-advisories"
    | "cisa-ics"
    | "msrc"
    | "paloalto"
    | "fortinet"
    | "cisco"
    | "aws"
    | "gcp"
    | "splunk"
    | "okta"
    | "connectwise"
    | "chrome"
    | "dfir-report"
    | "unit42"
    | "cybersecuritynews"
    | "thehackernews"
    | "bleepingcomputer"
    | "socradar"
    | "socprime"
    | "fluency";

export const ALL_FEED_SOURCES: FeedSourceId[] = [
    "cisa-kev",
    "cisa-advisories",
    "cisa-ics",
    "msrc",
    "paloalto",
    "fortinet",
    "cisco",
    "aws",
    "gcp",
    "splunk",
    "okta",
    "connectwise",
    "chrome",
    "dfir-report",
    "unit42",
    "cybersecuritynews",
    "thehackernews",
    "bleepingcomputer",
    "socradar",
    "socprime",
    "fluency",
];

/** Research publications: articles about observed attacks, not vendor advisories. */
export const RESEARCH_SOURCES: FeedSourceId[] = ["dfir-report", "unit42"];

/** Sources whose every advisory and attack announcement is posted, whatever the scope lists say. */
export const SUBSCRIBED_SOURCES: FeedSourceId[] = ["fluency"];

/*
 * Vendors whose every advisory names one of our tools by the vendor's name, so
 * the "advisory for an in-scope security product" rule would post them all
 * (about 28 a month from Splunk and Okta). Only High and Critical ones are
 * posted, and any the vendor says are exploited (owner's choice, 2026-12-08).
 */
export const SEVERE_ONLY_SOURCES: FeedSourceId[] = ["splunk", "okta"];

/*
 * News sites: secondary reporting of other people's findings. Never read for indicators.
 * SOCRadar is listed for its news: its threat-intelligence articles are read as
 * research and its dark-web posts as claims (see parseSocradar). SOC Prime's
 * write-ups retell vendor advisories, so they are news too.
 */
export const NEWS_SOURCES: FeedSourceId[] = ["cybersecuritynews", "thehackernews", "bleepingcomputer", "socradar", "socprime"];

/** How each source is named to analysts. */
export const SOURCE_LABELS: Record<FeedSourceId, string> = {
    "cisa-kev": "CISA KEV",
    "cisa-advisories": "CISA",
    "cisa-ics": "CISA ICS",
    msrc: "Microsoft",
    paloalto: "Palo Alto Networks",
    fortinet: "Fortinet",
    cisco: "Cisco",
    aws: "AWS",
    gcp: "Google Cloud",
    splunk: "Splunk",
    okta: "Okta",
    connectwise: "ConnectWise",
    chrome: "Google Chrome",
    "dfir-report": "The DFIR Report",
    unit42: "Unit 42",
    cybersecuritynews: "Cyber Security News",
    thehackernews: "The Hacker News",
    bleepingcomputer: "BleepingComputer",
    socradar: "SOCRadar",
    socprime: "SOC Prime",
    fluency: "Fluency Security",
};

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

/**
 * confirmed: listed in CISA KEV. reported: the source itself says it has been
 * exploited. none: no exploitation evidence, which is not proof of safety.
 */
export type Exploitation = "confirmed" | "reported" | "none";

export type Priority = "P1" | "P2" | "P3" | "ignore";
export type Confidence = "high" | "medium" | "low";

export type IocType = "ipv4" | "ipv6" | "domain" | "url" | "sha256" | "sha1" | "md5" | "filename";

export type Ioc = {
    type: IocType;
    /** Exactly as the source wrote it, including any defanging. */
    value: string;
    /** The page the indicator was taken from. */
    source: string;
    /** The source's own caution about using it, or a note that the list was capped. */
    note?: string;
};

export type RawItem = {
    source: FeedSourceId;
    /** Source family plus the source's own id, so one advisory has one key across feeds. */
    itemKey: string;
    title: string;
    url: string;
    publishedAt: string | null;
    /** Plain text used for matching, capped. */
    text: string;
    cves: string[];
    severity: Severity;
    /** What the source's own text says about exploitation. */
    exploitationClaim: "reported" | "denied" | null;
    /** Products named by structured fields or the advisory title. */
    products: string[];
    /** Platforms implied by the source itself, such as AWS for an AWS bulletin. */
    platforms: string[];
    /** CISA ICS deployment sectors, when given. */
    sectors: string[];
    iocs: Ioc[];
    /** True for KEV catalog entries. */
    kevListed: boolean;
    /** True for research articles, whose claims are not vendor or CISA statements. */
    research?: boolean;
    /** True for news reports, which retell other people's findings: unverified like research. */
    news?: boolean;
    /** ATT&CK technique IDs the article's own text states, checked against MITRE's data. */
    attack?: string[];
    /** From a source the SOC follows in full: posted even when no scope list matches. */
    subscribed?: boolean;
    /** A report of what actors claim on criminal forums and markets: unverified, and posted only when it names our tools. */
    darkWeb?: boolean;
};

export type Evaluation = {
    priority: Priority;
    confidence: Confidence;
    exploitation: Exploitation;
    /** Why this priority, in plain words. */
    reasons: string[];
    matchedBioPharma: string[];
    matchedSecurityProducts: string[];
    matchedLogSources: string[];
    products: string[];
    platforms: string[];
};

export type EvaluatedItem = RawItem & Evaluation;

export type ProviderOutcome = {
    source: FeedSourceId;
    status: "success" | "failed";
    items: number;
    error: string | null;
    durationMs: number;
};
