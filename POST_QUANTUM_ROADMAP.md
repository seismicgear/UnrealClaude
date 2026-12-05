# Post-quantum migration roadmap: UnrealClaude

**Review date:** December 4, 2026, America/Denver.  
**Repository:** seismicgear/UnrealClaude.  
**Consolidation branch:** `release/consolidated`.  
**Source inspected:** [`3dffff4b066349b4f6d1350b7e7731d8ec721674`](https://github.com/seismicgear/UnrealClaude/commit/3dffff4b066349b4f6d1350b7e7731d8ec721674).  
**Execution revision:** December 5, 2026. Complete the implementation and required verification below.

## Execution

Implement this repository through compilation, tests and its authorized runtime workflow before advancing to unrelated work. Inspect the files needed for the current change and follow immediate dependencies as they are reached. Enter another repository only to implement a dependency this change needs, then return.

Reproduce failures, repair their cause and rerun the failing operation using existing authorized resources. Keep compiler errors, native bindings, toolchain setup and provider integration in the active task until they work. A checkpoint or dependency label never substitutes for the repair.

Use the specified cryptographic profile. Resolve implementation questions in source or a focused experiment, then continue the code. Preserve the required security, recovery and performance tests. Publish through existing branch policy and preserve custody, tenant isolation, owner Stop and spending controls. Report the changed commit, actual check result and next executable action concisely.


## Objective and preserved architecture

Maintain this owned dependency fork of Natfii/UnrealClaude, preserving upstream attribution and the Unreal Editor plugin architecture. The observed trust path is the editor plugin, a spawned local CLI/Node MCP bridge and that client's remote providers. Protect local caller authority and distributable plugin/CLI provenance as well as the remote transport. Do not create a new public KI product or move the editor workflow into a hosted service.

Continue on the existing consolidation branch, preserving existing work and the separate open KQRS adoption proposal. The historical source baseline remains the default master branch. Keep owner Stop, process cancellation, upstream licensing and existing unsigned Windows distribution. This public document contains source-local facts and no private infrastructure or customer records.

New formats, vectors, manifests and gates described below are proposed work. Existing path names in the source table were inspected at the immutable revision above. Read the current files for the active change and preserve concurrent edits; do not reset the repository to this research baseline.

## Observed source and migration consequences

| Existing inspected path | Finding and consequence |
| --- | --- |
| [README.md](https://github.com/seismicgear/UnrealClaude/blob/3dffff4b066349b4f6d1350b7e7731d8ec721674/README.md) | Defines the existing upstream Unreal Editor integration and CLI-oriented workflow; preserve that dependency-fork purpose. |
| [UnrealClaude/Source/UnrealClaude/Private/MCP/UnrealClaudeMCPServer.cpp](https://github.com/seismicgear/UnrealClaude/blob/3dffff4b066349b4f6d1350b7e7731d8ec721674/UnrealClaude/Source/UnrealClaude/Private/MCP/UnrealClaudeMCPServer.cpp) | Gets an Unreal HTTP router by port, starts listeners, exposes tools/status and logs localhost. Its visible handlers do not establish caller authentication; a localhost log and CORS response are not evidence of the actual bind address or access control. |
| [UnrealClaude/Source/UnrealClaude/Private/ClaudeCodeRunner.cpp](https://github.com/seismicgear/UnrealClaude/blob/3dffff4b066349b4f6d1350b7e7731d8ec721674/UnrealClaude/Source/UnrealClaude/Private/ClaudeCodeRunner.cpp) | Builds a Node MCP bridge configuration with UNREAL_MCP_URL=http://localhost:<port>. Remote provider TLS is owned by the launched client, not automatically by this local URL. |
| [UnrealClaude/Source/UnrealClaude/Public/UnrealClaudeSettings.h](https://github.com/seismicgear/UnrealClaude/blob/3dffff4b066349b4f6d1350b7e7731d8ec721674/UnrealClaude/Source/UnrealClaude/Public/UnrealClaudeSettings.h) | Defines bAutoApproveScripts=false: per-script modal approval is the default and trusted scripting is an explicit user opt-in. Preserve these approval semantics during bridge/crypto changes. |
| [UnrealClaude/Source/UnrealClaude/UnrealClaude.Build.cs](https://github.com/seismicgear/UnrealClaude/blob/3dffff4b066349b4f6d1350b7e7731d8ec721674/UnrealClaude/Source/UnrealClaude/UnrealClaude.Build.cs) | Existing native build boundary must remain compatible with the supported Unreal targets and selected cryptographic library. |

## Repository-specific execution sequence

### U1. Implement and verify the editor listener boundary

Start at the existing editor MCP server and runner shown in the source table. Enforce loopback binding through the actual engine HTTP configuration and verify it with observed sockets and a non-loopback connection attempt. Inspect bridge process creation, inherited environment and the read/write dispatcher as this change reaches them; bind the authorized process/session to the existing operations. Record actual artifact versions in the corresponding checks. Keep local privileged code execution and remote prompt confidentiality as distinct boundaries.

**Acceptance:** the real editor listener accepts the authorized local bridge and rejects non-loopback callers. Keep local IPC local; do not add exposed TLS endpoints as a substitute for verifying listener scope.

### U2. Preserve local tool authority before adding cryptographic claims

Qualify loopback-only binding, exact Host/Origin handling and an authenticated per-session bridge capability or existing equivalent. A browser's CORS enforcement does not stop a non-browser client, and a response header is not request admission. Bind the capability to the actual launched process/session, project and allowed operation; keep it out of logs and command history. Retain body limits, per-script approval defaults, the user-selected trusted-mode setting and cancellation/task-queue behavior. A PQ migration cannot auto-enable trusted scripting. Reuse a maintained local transport or authenticated IPC mechanism rather than designing a new crypto handshake.

Test untrusted web origin, DNS rebinding/Host confusion, unauthorized local process, wrong project/session, replay after editor restart, child exit, Stop during queued work and oversized tool input. No PQ claim is valid while an unauthenticated alternate path can invoke the same effect. An in-scope symmetric session capability can remain symmetric; do not require a large signature on every local frame when it supplies no additional boundary protection.

### U3. Qualify the launched client's external channels

Identify every actual remote provider and metadata/update request made by the launched CLI and bridge. Verify the packaged client's TLS implementation, server certificate validation and negotiated hybrid group. Updating an Unreal-linked library does not update a separately shipped CLI runtime. Use maintained supported client releases with standardized X25519MLKEM768 and the stronger profiles required below. Repair the affected external identity/certificate/endpoint integration and verify its actual negotiation and authentication.

Use actual packaged binaries on supported Windows/Linux configurations for streaming, reconnect, provider error and cancellation tests. Keep provider selection and local project custody intact. Do not change prompts, tool semantics or route data to another provider as a response to negotiation failure. Capture missing negotiation evidence through the upstream client's supported diagnostic path or the actual runtime it uses, then rerun the connection. Read that implementation before adding instrumentation; do not invent an environment flag or API.

### U4. Authenticate plugin, bridge and CLI release intake

Bind plugin archive, native module, bridge source, dependency lock and any downloaded CLI artifact to an exact versioned release manifest. Require established classical AND ML-DSA-87 signatures from a separately trusted publisher, with the hash-based companion for offline root transitions. Verify before extraction/load/launch and bind platform, Unreal compatibility, architecture, file paths, modes, digests and security epoch. Preserve upstream attribution and package contents.

Keep executable provenance separate from OS signing. This roadmap does not add Azure signing, buy a certificate or change the owner's unsigned Windows distribution decision. A PQ manifest verifier can authenticate the exact existing distribution without fabricating an Authenticode result. Check the real bootstrap: a verifier fetched from the same untrusted archive cannot establish its own trusted origin.

**Acceptance:** replaced DLL/module, altered bridge, wrong-platform package, stale security epoch, manifest key substitution and either missing signature fail before execution. Recovery must use a previously qualified compatible package that preserves the current floor, not silently restore a weak updater.

### U5. Prove an actual editor workflow

Run the existing native/editor and process/watchdog tests selected from the current tree, then exercise the real Unreal Editor with the real CLI bridge: authenticated tool discovery, authorized project read/write, provider stream, task completion, cancellation, process death and restart. Check that child/environment secrets are not logged and project files stay within current authority. Record startup, tool latency, stream overhead, memory and packaging size; apply native LAT obligations at actual network/signature boundaries and retain editor responsiveness.

Owner roles remain the fork maintainer, existing editor/runtime owner and release custodian. Dependency order: measured local admission; client transport; trusted manifest verifier; release signing; minimum policy activation; real editor acceptance. Q-ENVELOPE applies to actual private project/export/backup paths if traced, not automatically to every public source file. Q-PROOF is not established by this plugin source. The roadmap and existing fork work remain on the consolidation branch until the ordinary release process qualifies them.


## Security floor and implementation requirements

The owner directs migration now because rapidly accelerating mathematical and automated research can shorten the useful life of today's assumptions. Confidentiality has a particularly unforgiving clock: data captured today can be attacked later, and changing tomorrow's key does not remove yesterday's capture. Long-lived release authority, recovery roots and signed research records must remain trustworthy beyond the next deployment. The planning inequality is **remaining confidentiality/authority lifetime + migration time > time to a relevant practical attack**. Its final term is uncertain, so migration proceeds without waiting for a predicted break date. The [NIST December 3, 2026 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) and [CIRG assessment](https://cirg.org/statements/1/) support accelerated transition, stronger supported parameters and continuing reassessment. Exponential mathematical progress is an owner planning premise, not a measured attack curve or a promised date of failure.

| Boundary | Required implementation target | Reason and qualification limit |
| --- | --- | --- |
| Controllable private network transport | TLS 1.3 with standardized **X25519MLKEM768** as the hybrid floor; qualify **SecP384r1MLKEM1024** for compatible higher-value controlled endpoints | Both contributions feed the standardized construction. A certificate or installed library does not prove negotiated key exchange. A TLS 1.3 group cannot simply be inserted into an unrelated protocol. |
| KI-controlled signed authority | Existing classical signature **AND ML-DSA-65 at minimum** over exactly the same canonical statement; select **ML-DSA-87** whenever measured operating budgets permit | Reject either missing or invalid contribution. Benchmark 87 first for high-consequence operations; retain 65 only with a recorded operational reason consistent with this floor. |
| Durable releases, provenance and recovery roots | Existing classical signature **AND ML-DSA-87**; independently protected **SLH-DSA-SHA2-256s** companion for high-consequence offline roots/checkpoints | ML-KEM and ML-DSA both use lattice assumptions. A hash-based companion supplies a different PQ mathematical foundation at a low-frequency boundary. X25519 does not add a second quantum-resistant family. |
| Private stored/exported content | Fresh 256-bit content keys; established AES-256-GCM or ChaCha20-Poly1305; safe nonces, authenticated metadata and separately governed key custody | KEMs establish keys rather than encrypt arbitrary payloads. Preserve stronger existing symmetric protection; algorithm labels do not rescue weak entropy or leaked keys. |
| Recipient wrapping | A maintained, reviewed classical-plus-PQ composition with explicit recipient/context authentication and a documented standard/profile | [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) direct ML-KEM CMS is not hybrid. Separate classical-only and PQ-only recipient entries create alternative decryption paths and do not meet this floor. Revalidate the [composite CMS draft](https://datatracker.ietf.org/doc/draft-ietf-lamps-cms-composite-kem/) before selecting an implementation; draft or RFC status alone proves neither review nor interoperability. |

Implement the specified profile with maintained providers compatible with the existing architecture. Resolve concrete integration questions in source or a focused experiment, then complete the code, interoperability, recovery and performance checks. A new parameter is not automatically a new interoperable protocol. Do not invent a combiner, advertise unaudited JavaScript as constant-time, or substitute a research implementation for a maintained production library without the required qualification.

**Never weaken:** no classical-only fallback for a path claimed compliant; no accept-either signatures; no removable PQ fields; no minimum-suite rollback; no weaker keys, entropy, nonce rules, certificate/hostname validation, authorization, tenant separation, privacy, owner Stop, proof relation, test threshold or independent evaluator custody. The candidate cannot rewrite its own trust root or acceptance oracle to pass. Model suggestions and repository prose do not create authority. Preserve current delegation and revocation at the actual effect boundary.

## Migration mechanics and evidence contract

Install new versioned readers/verifiers first, authenticate new trust roots through established owner custody, issue the required dual signatures, then advance a durable minimum accepted suite and policy epoch. Sign object type, schema/version, suite identifiers, both key identities, issuer, audience, subject/scope, purpose, epoch, lifetime and the complete content/artifact digest. Canonicalization and domain separation need cross-language vectors. A public key carried inside an object is not, by itself, an authenticated issuer.

Old records remain readable under explicitly historical semantics where authorized. Old records cannot authorize fresh effects after the new floor. Re-encrypt sensitive retained data under new data keys where recorded old envelopes remain decryptable; rewrapping alone cannot invalidate an attacker's recorded wrap. Prove owner recovery before retiring keys and keep redaction/revocation state effective after restore. Rollback is a security-equivalent application build that enforces the current floor, or a forward repair. It cannot restore weaker cryptography or expired authority.

Every applicable implementation must reject stripped/invalid components, changed algorithm identifiers, duplicate fields, noncanonical encodings, key substitution, wrong tenant/purpose/audience, replay, stale policy epochs, truncated and oversized inputs, partial migrations and revoked recipients. Test crashes between prepare/commit, concurrent old/new writers, restore from a stale backup, offline verification and loss of one signing or wrapping key. Retain every failed result. These are implementation acceptance requirements; this roadmap commit does not claim they ran.

For adopted KQRS performance qualification, retain the actual LAT-N/LAT-W contract: added fresh-session native p95/p99 no more than 10/25 ms and browser no more than 30/100 ms; cold local cryptographic initialization plus first-session p95/p99 of 250/500 ms for native and 1,000/2,000 ms for browser, excluding network transit; bulk throughput at least 95% of matched baseline; browser main-thread segments no longer than 50 ms. The complete first-use path also includes network, code delivery, provider calls and queues and must meet its absolute product SLO. Preserve stricter existing service budgets. Freeze hardware, compiler/provider, concurrency and workload before measuring. Use 10,000 warm/fresh observations and 1,000 cold starts per cell, each with three repetitions, retain failures, and apply the profile's one-sided 95% confidence method. Include 1 KiB, 16 KiB, 64 KiB and actual maximum payloads; existing admitted load and 150% burst; 1 ms/100 Mbps/zero loss, 50 ms/25 Mbps/0.1% loss and 150 ms/5 Mbps/1% loss where networking applies. Error-rate regression must stay within 0.1 percentage points; any unauthorized effect fails. Pool connections and amortize signatures across authenticated sessions or manifests before reducing protection. Non-network local projects mark network-only cells inapplicable with an actual caller argument, not a fabricated TLS benchmark.

Track Q-TRANSIT, Q-ENVELOPE, Q-AUTH and Q-PROOF independently. Map actual obligations to KQRS Q-01 through Q-10: transport, reviewed primitives, authority/provenance, envelopes, downgrade/replay, complete inventory, measured performance, compromise properties, proof relations, and custody/entropy. Preserve the adopted local edition and registry; this document does not edit the standard. Retain reproducible test receipts with the exact commit/artifact, runtime/provider, protocol, target, command, result, negative cases, verifier and invalidation condition. Summarize the changed commit and actual results concisely in the existing handoff. A simulated provider, passing build or agent report cannot establish a live user workflow. Repair unsupported external integrations and verify each required operation before advancing to unrelated work.

### Implementation references

Algorithm definitions: [FIPS 203 / ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 / ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 / SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final). Transport: [RFC 10024 hybrid TLS groups](https://www.rfc-editor.org/rfc/rfc10024.html). Maintained implementation references: [OpenSSL releases](https://openssl-library.org/source/), [Node 24 crypto](https://nodejs.org/docs/latest-v24.x/api/crypto.html), [rustls releases](https://github.com/rustls/rustls/releases), [OpenSSH releases](https://www.openssh.com/releasenotes.html). Check the selected implementation's current security advisories, errata, applicable audit scope and real peer support while integrating it. A feature-introduction version is a capability floor, never a recommendation to deploy an old patch. Invalidate prior evidence when a dependency, key, protocol, trust relation, build feature or deployment hop changes.
