# Security Policy

Thanks for taking the time to engage with the project! We believe in the concept of [coordinated disclosure](https://en.wikipedia.org/wiki/Coordinated_vulnerability_disclosure) and currently expect a 60 day grace period for resolution of any outstanding issues.

## Quality standards

Despite being a volunteer-driven project, we take all reports seriously, which
significant serious time and effort to manage.

Reporters who repeatedly send security reports for non-security issues, or low
quality issue reports may be blocked from further interaction with the project
without further notice.

### AI usage in vulnerability reports

Please review our project's
[AI usage policy](https://github.com/kanidm/kanidm/blob/master/book/src/developers/ai_llm_policy.md),
and avoid LLM outputs in issues.

Importantly, note that while we allow AI/LLM usage to discover vulnerabilities,
if you use AI/LLMs to generate the security report we will resolve the issue but
will not grant you credit or publish the advisory to acknowledge you.

_We are not the humans for your agent's loop._

### Static analysis tools

We consider outputs of static analysis tools in a similar bucket to LLM usage - validating the
correctness of these outputs prior to submission is _your_ responsibility.

## Supported versions

Typically, only the most recent release and current HEAD of the main branch will be supported.

## Scope

We generally do not consider issues with these pre-conditions as security risks in scope:

- Features or functions marked with "danger" or "unsafe" (not to be confused with the `unsafe` Rust keyword) which already describe the security risk
- Using a compromised [authenticator](https://www.w3.org/TR/webauthn-3/#authenticator), [client device](https://www.w3.org/TR/webauthn-3/#client-device) or [relying party](https://www.w3.org/TR/webauthn-3/#relying-party)
- Physical access to an authenticator, client device, or relying party (server)
- Using an attacker-controlled network
- Access to hyperscaler levels of computing power (or larger)
- Adding an attacker's TLS certificate to a device's trust store
- Direct communication with an authenticator on a transport level (eg: USB)
- Bypassing TLS certificate validation checks
- DNS hijacking
- Enabling debug logging, or the ability to read log outputs, unless they are sent to an untrusted party by this library (eg: relying party to a client)
- Manipulating the relying party's storage (eg: a database)
- Using an authenticator which does not implement CTAP correctly
- Using a non-certified authenticator
- Using a browser or operating system which is not fully patched, is no longer in "mainstream" support, or is otherwise obsolete
- Using a virtual authenticator
- Using WebAuthn over an insecure transport (eg: HTTP)
- XSS or HTML injection vulnerabilities in the relying party

These largely align with [FIDO's security assumptions](https://fidoalliance.org/specs/common-specs/fido-security-ref-v2.1-ps-20220523.html#fido-security-assumptions).

The `webauth-rs` project is split into multiple crates that have different
levels of security sensitivity:

- [`webauthn-rs`](https://docs.rs/webauthn-rs/): an
  [opinionated](./README.md#what-do-you-mean-by-opinionated), high-level, safe,
  use-case driven API for WebAuthn Relying Parties (web applications).

  We are most interested in hearing about issues in this.

- [`webauthn-rs-core`](https://docs.rs/webauthn-rs-core/): low-level, unsafe,
  protocol-level interactions for WebAuthn Relying Parties.

  This crate offers insecure APIs because it provides a more complete set of
  WebAuthn features, making it easier to "hold wrong". We normally only care if
  this affects one of our other crates, so we have a higher bar for issues.

- [`webauthn-rs-proto`](https://docs.rs/webauthn-rs-proto/): WebAuthn IDL
  datatypes, with WASM and JSON (serde) bindings.

  This is a type library; ideally there should not be bugs there.

- [`webauthn-rp-proxy`](./webauthn-rp-proxy/README.md): standalone binary for
  using `webauthn-rs` in non-Rust applications via a JSON-over-stdio API.

  We are interested in hearing about issues in this, with the caveat that
  _server-provided_ values are considered the caller's responsibility.

- [`webauthn-authenticator-rs`](https://docs.rs/webauthn-authenticator-rs/):
  CTAP 2 authenticator interface library for native applications, supporting
  BTLE, caBLE/Hybrid, NFC and USB authenticators on Linux, macOS and Windows,
  and safe wrappers for Windows 10's WebAuthn API.

  This is a "pre-1.0" library, and still under active development. It is mainly
  intended for Kanidm's CLI, which is more constrained than a typical web
  browser. This may not support some WebAuthn features if they are not needed,
  so may not have a way to signal security-sensitive activities (eg:
  cross-origin requests).

  There are some security measures which are practically unenforcable, as it is
  a native client library (eg: requiring a secure communication channel with the
  RP).

- [`fido-key-manager`](./fido-key-manager/README.md): command-line tool for
  managing CTAP 2 hardware authenticators on Linux, macOS and Windows.

- [`fido-mds`](https://docs.rs/fido-mds/): library for cryptographically
  verifying, parsing and post-processing the FIDO Metadata Service, used for
  attesting certified hardware FIDO authenticators.

  We are interested in hearing about issues, but FIDO don't keep to their own
  schema making it difficult to enforce this.

- [`cable-tunnel-server`](./cable-tunnel-server/README.md): a caBLE/Hybrid
  WebSocket tunnel service demo.

  This is not intended for public deployment.

## Recommended reading

Before submitting a report, please familiarise yourself with the standards which
are relevant to the issue you're reporting, as they provide important context
that might save you a bug report.

The most important resources are marked in **bold** with ⭐️:

- [**The Rust Programming Language**](https://doc.rust-lang.org/book/) ⭐️ (the language this library is written in)
- [Bluetooth Core Specification 6.0](https://www.bluetooth.com/specifications/specs/core-specification-6-0/) (used for BTLE and caBLE authenticators)
- FIDO:
  - [**CTAP v2.3**](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) ⭐️ (the protocol used to communicate with authenticators)
  - [CTAP v2.2](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html)
  - [CTAP v2.1 (with errata)](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html)
  - [CTAP v2.0](https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html)
  - [Proximity Exchange Protocol](https://fidoalliance.org/specs/hybrid/proximity-exchange-protocol-v1.0-wd-20260717.html) (caBLE/Hybrid transport)
  - [**Security Reference**](https://fidoalliance.org/specs/common-specs/fido-security-ref-v2.1-ps-20220523.html) ⭐️ (threat analysis and security assumptions for CTAP and WebAuthn)
- [ISO 7816-4](https://en.wikipedia.org/wiki/ISO/IEC_7816) (used for NFC and smart-card authenticators)
- WebAuthn:
  - [**Publicly-known specification issues**](https://github.com/w3c/webauthn/issues) ⭐️
  - [Level 4 (working draft)](https://www.w3.org/TR/webauthn-4/)
  - [**Level 3**](https://www.w3.org/TR/webauthn-3/) ⭐️
  - [Level 2](https://www.w3.org/TR/webauthn-2/)
  - [Level 1](https://www.w3.org/TR/webauthn-1/)

## Reporting a vulnerability

You can report a security vulnerability in two ways:

- [Report a vulnerability privately using GitHub security advisories][1]

- via email to our core team: [William](mailto:william@blackhats.net.au) and
  [James](mailto:james+kanidm@terminaloutcomes.com)

If you have found an issue where you're not sure whether it is a "real security
bug", please report it as a security bug. We can re-triage the issue as a
regular issue if it turns out to not have security impacts.

We expect all reports to have been verified by a human before submission.
Properly triaging and investigating all issues (not just security relevant)
takes up time, and we are a volunteer-driven project.

We will endeavour to respond to your request as soon as possible.

We do not offer bounties, but acknowledgement will be made if you like.

[1]: https://github.com/kanidm/webauthn-rs/security/advisories/new
