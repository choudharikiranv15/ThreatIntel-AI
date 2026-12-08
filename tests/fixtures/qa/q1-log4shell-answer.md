1. **Vulnerability Description**  
   Apache Log4j2 versions 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.15.0) are vulnerable to a remote code execution (RCE) flaw (commonly known as Log4Shell). JNDI features used in configuration, log messages, and parameters do not protect against controlled attacker-end points and LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled.  
   *(Source: NVD CVE Record - CVE-2021-44228, retrieved 2026-12-07)*

2. **Affected Products and Versions**  
   - **Apache Log4j2:** Versions `>= 2.0-beta9` through `< 2.15.0` (notable affected ranges include `>= 2.0.1, < 2.3.1`, `>= 2.4.0, < 2.12.2`, `>= 2.13.0, < 2.15.0`, and version `2.0`).  
   - **Vendor Specifics (Red Hat):** Red Hat assesses 62 product packages (with 43 fixed packages shipped via backports, 1 affected, 17 not affected, and 1 unknown). For example, Red Hat Integration Camel Quarkus 1 (`log4j-core`) is marked as affected. Other vendor products outside Red Hat have not been comprehensively assessed or retrieved here.  
   *(Sources: NVD, Red Hat Security Data API, and OSV records, retrieved 2026-12-07)*

3. **CVSS Score and Severity**  
   - **NVD Assessment:** CVSS v3.1 base score **10.0 (CRITICAL)**. Vector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` (Assessed by NIST).  
   - **Red Hat Assessment:** CVSS v3 base score **9.8**, Severity: **Critical**.  
   *(Sources: NVD and Red Hat CVE records, retrieved 2026-12-07)*

4. **Known Exploitation Status**  
   CVE-2021-44228 is listed in the **CISA Known Exploited Vulnerabilities (KEV) catalog** (added on 2021-12-10) with active exploitation known and associated with ransomware campaign use. FIRST EPSS estimates a **100.0%** probability of exploitation in the next 30 days (scored 2026-12-07).  
   *(Sources: CISA KEV and FIRST EPSS, retrieved 2026-12-07)*

5. **CISA KEV Status**  
   - **Listed** in the CISA KEV catalog.  
   - Required action per CISA: Apply updates or follow vendor instructions for all affected software assets.  
   *(Source: CISA KEV catalog version 2026.12.07)*

6. **Available Remediation and Mitigation**  
   - **Upgrades / Patches:** Upgrade Apache Log4j2 to version `2.15.0` (or `2.3.1` / `2.12.2` depending on the minor branch). Ecosystem packages such as `org.apache.logging.log4j:log4j-core` list fixed versions `2.15.0`, `2.3.1`, and `2.12.2`. Red Hat and other vendors have shipped backported fixes across affected product packages.  
   - **Mitigation (when patching is not immediately possible):** In previous Log4j versions (2.10 to 2.14.1), this behavior can be mitigated by setting system property `log4j2.formatMsgNoLookups` to `true` or removing the `JndiLookup` class from the classpath.  
   *(Sources: NVD, Red Hat, and OSV advisories, retrieved 2026-12-07)*

7. **All Source References**  
   - **NVD CVE Record:** `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228` (Retrieved 2026-12-07)  
   - **CISA KEV Entry:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (Retrieved 2026-12-07)  
   - **Red Hat CVE Record:** `https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2021-44228.json` (Retrieved 2026-12-07)  
   - **OSV Record:** `https://osv.dev/vulnerability/CVE-2021-44228` (Retrieved 2026-12-07)  
   - **FIRST EPSS Score:** `https://api.first.org/data/v1/epss?cve=CVE-2021-44228` (Retrieved 2026-12-07)
