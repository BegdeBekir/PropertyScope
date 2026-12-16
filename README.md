<div align="center">

# PropertyScope

**Proves mass assignment by reading the object back, and flags sensitive JSON properties the application's own client code never uses (OWASP API3:2023).**

[![build](https://github.com/BegdeBekir/PropertyScope/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/PropertyScope/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/PropertyScope?label=release&color=orange)](https://github.com/BegdeBekir/PropertyScope/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

PropertyScope (Mass Assignment & Excessive Data Exposure Tester) tests **object-property-level authorization**
(OWASP API3:2023) using only what the application itself reveals. It takes mass-assignment candidates **from the
application's own objects** — properties the read model returns but the write never sends — never from a word list, and
it proves a finding by **reading the object back with the same session**: a value that is only echoed in the write
response is not a finding. Passively, it indexes the property names the application's **own JavaScript and HTML**
use, and reports a sensitive property as excessive data exposure only when no observed client code reads it.

## Features

- **Verified mass assignment**: candidates are learned from the object itself (present in the read model, absent from the write body, privilege/ownership/financial or named by you); a type-appropriate changed value is injected (boolean flip, distinctive number, marker string), isolated by bisection, and the object is **read back with the same session**. Value persisted = **CONFIRMED** (High for privilege/ownership/financial properties, else Medium); value only echoed in the write response = **"echoed only"**, which is not a finding. No property name is ever guessed.
- **Excessive data exposure against the app's own client code** (passive scan check): a sensitive property (password/hash, token, secret, MFA/OTP seed, SSN, card/IBAN, role/isAdmin/permissions, and other users' contact details inside list responses) that the API returns but **no observed JavaScript or HTML of the application uses**. Withheld until client code has been observed, so an incomplete capture does not cause false positives. No request is sent.
- **Object-model learner**: from in-scope JSON responses it builds endpoint templates (ids normalised to `{id}`), the property paths they return, types and samples; a front-end usage index covers member access, bracket access, destructuring and template bindings. Learning works from the Proxy (Community) and from Burp's passive scanner (Professional).
- **Safe by default**: the mass-assignment test runs on an explicit context-menu action, has a request delay, and **restores original values** afterwards; an incomplete restore is shown in the table and logged. An opt-in active scan check (off by default) runs the same engine on PUT/PATCH requests only, only while restore is on, with a bounded number of candidates.
- **Property matrix** (endpoint template × property → returned / used-by-client / writable), exportable as HTML / Markdown / CSV; results table with evidence, Burp scanner issues, and project persistence.

## Compared with similar extensions

PropertyScope takes mass-assignment candidates from the application's own objects and proves each one by reading the object back; it never guesses property names.

- **Candidates come from the object itself** (present in the read model, absent from the write body), so it tests the properties this API actually has. The "OWASP API Security Top 10 Scanner" tries a generic, guessed list of property names; Param Miner guesses hidden parameter names. PropertyScope does no dictionary guessing at all.
- **Proof by read-back with the same session**: a property merely echoed in the write response is reported as "echoed only" and is **not** a finding — the common false positive of tools that read only the write response. Original values are restored afterwards.
- **Exposure judged against the application's own client code**: an excessive-data-exposure finding requires that no observed JavaScript or HTML of the application uses the property, and is withheld until client code has been seen. Neither rival analyses front-end usage.

## How it works

1. Browse the application through Burp so its JSON responses and its JavaScript / HTML load into Proxy. PropertyScope learns the object models and the client's property usage automatically.
2. Sensitive properties returned but never used by the client are listed as **EXPOSURE** rows, and Burp's passive scanner reports them as issues (Professional).
3. To test writes, right-click a POST/PUT/PATCH request with a JSON body → **PropertyScope: test mass assignment**. Optionally let active scans run the same test on PUT/PATCH requests.

| Verdict | Meaning |
|---|---|
| **EXPOSURE** | The endpoint returns a sensitive property that no observed client code uses. |
| **CONFIRMED (persisted)** | An injected property the client never sends was written and survived a read-back as the same user. |
| **echoed only** | The write response reflected the injected property, but a read-back shows it was not stored (not a finding). |
| **not writable** | The candidate was rejected — the server enforces the property. |
| **UNVERIFIABLE** | The object could not be read back to decide, or the read-back setting is invalid. |
| **restore incomplete** | An original value could not be written back; check the object manually. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`PropertyScope.jar`** from the [latest release](https://github.com/BegdeBekir/PropertyScope/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **PropertyScope** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Log in and use the application through Burp (as a normal user) so that its API responses **and** its front-end JavaScript/HTML are captured in Proxy.
2. Open the **PropertyScope** tab to see learned endpoints, the exposure findings, and the property matrix (Export property matrix…). The status line counts tested writes, confirmed findings and errors (details in the extension's Errors tab).
3. To test a write, right-click the POST/PUT/PATCH request → **PropertyScope: test mass assignment**. Red rows are confirmed, read-back-verified findings.
4. Use *Read-back URL / path* to pin the GET that returns the object when it is not the write's own path (e.g. a POST that creates a resource), and *Extra candidate properties* to also test other properties of the read model.
5. Original values are restored after each test; adjust the request delay for rate-limited targets.
6. Optional (Professional): tick *Also run the mass-assignment test in active scans* to let Burp's scanner test PUT/PATCH requests. It changes your own object during the scan and restores it, so it is off by default.

## Settings

- **Learn object models & client usage from traffic** — the learner (on by default); **In-scope traffic only** restricts it to Burp's scope.
- **Report confirmed findings as Burp issues**, **Restore original values after a mass-assignment test**.
- **Also run the mass-assignment test in active scans** — off by default; PUT/PATCH with a JSON object body only, only while restore is on, at most 16 candidates per request.
- **Read-back URL / path** — optional; an absolute path or full http(s) URL of the GET used to read an object back. An invalid value is shown in red and tests are reported as UNVERIFIABLE until it is fixed.
- **Extra candidate properties** — comma-separated names of read-model properties to test in addition to privilege/ownership/financial ones. Names that are not property identifiers are shown in red and skipped.
- **Delay between requests (ms)**.

Scanner issues and the scan checks need Burp Suite Professional; the learner, the manual test, the results table, the matrix export and reports all work in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Excessive data exposure: sensitive property not used by the client (Medium) — a sensitive property the API returns that no observed client code uses (passive scan check).
Mass assignment: property writable although the client never sends it (High for privilege/ownership/financial properties, otherwise Medium) — proven by reading the object back with the same session.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| PropertyScope tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/PropertyScope.jar`.

```bash
git clone https://github.com/BegdeBekir/PropertyScope.git
cd PropertyScope
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/PropertyScope.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.propertyscope` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/PropertyScope/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/propertyscope/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| **PropertyScope** (this one) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
