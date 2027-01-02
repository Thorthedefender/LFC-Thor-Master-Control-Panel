# LFC-Thor-Master-Control-Panel

Owner-only management of LFC server, application and database systems. Thor confirmed **Windows EXE and dedicated Android app only** on 2026-12-22, superseding the earlier browser proposal. One versioned LFC-owned control service, explicit target operations, shared authorization and audit. Separate from staff and attendee apps; no browser panel.

**Development status:** Owner service dev.38 and exact Master Windows24/Android22 development native clients now include independent registered TEST owning-store inventory, with prior resources/outcomes and Foundation65 pins retained. Actual unsigned EXE/APK and portable builds reproducible; actual signed local portable protocols and disposable SDK continuity verified. Historical packages and physical preparations remain immutable. No actual device installation, official signing or production access.

**Round 4 working candidate:** Windows25 identity and unsigned compile are recorded in [016.07](docs/transactions/016.07-ROUND4-WINDOWS-DEV25-NATIVE-COMPILE-WITNESS.md). Android23 now reserves a distinct version name and code in [016.09](docs/transactions/016.09-ROUND4-ANDROID-CANDIDATE-IDENTITY.md); a new exact unsigned compile is pending. The Android22 compile evidence remains separately recorded in [016.08](docs/transactions/016.08-ROUND4-ANDROID-NATIVE-COMPILE-WITNESS.md). Owner38 dependencies and published historical artifacts remain unchanged.

- Server: managed host/service inventory, health, diagnostics and approved lifecycle operations.
- Application: version/configuration validation, synthetic update/restart/rollback and health.
- Database: integrity, schema/migration preview, encrypted backup and isolated restore/recovery; no arbitrary SQL or direct cross-service database access.
- Native Windows/Android: distinct owner client audiences, MFA/step-up, scopes and secure OS custody; typed previews and audited operations with stable IDs.
- Production deployment, destructive actions, live funds, real privileges/enrollment and official signing remain separately gated. No GitHub Actions without Thor's approval.

[Build/scope plan](docs/BUILD_SCOPE_PLAN.md) | [Initial scope](docs/transactions/000-SCOPE.md) | [Owner amendment](docs/transactions/000.01-NATIVE_MANAGEMENT.md) | [Operating charter](https://github.com/Thorthedefender/LFC-Foundation/blob/main/docs/LFC_DOT_OPERATING_CHARTER.md)

Follow Rules 1/1.1 and modular source, synthetic fixtures, exact upstream pins, local tests, reviewed changes and rollback evidence. Thor retains final product authority.

## Current exact local Round 2 native build (Owner26 / Windows19 / Android17)

Use the independently signed Foundation dev.61 candidate from exact source
`63de67653d8ef973398e2a66cf7a8d76d6abf73b` and reviewed Owner25 source
`9c2731ce773e778879737e41e52f4f7a1ce4276a`. The native build scripts validate
the exact owner package and bound contract pins in config before compiling.

```sh
python scripts/build.py --output-dir dist/owner
python scripts/build_windows.py --candidate /path/to/foundation-dev61 --provider dist/owner/lfc-thor-master-control-panel-0.1.0-dev.25.pyz --output-dir dist/win --mode windows --compiler /verified/llvm-mingw/bin/x86_64-w64-mingw32-clang++ --curl /path/to/verified-static-curl
python scripts/build_android.py --candidate /path/to/foundation-dev61 --provider dist/owner/lfc-thor-master-control-panel-0.1.0-dev.25.pyz --output-dir dist/android --mode apk --sdk /verified/android-sdk
python tests/bound_bench_check.py /path/to/foundation-dev61
python tests/bound_bench_check_windows.py /path/to/foundation-dev61
python tests/bound_bench_check_android.py /path/to/foundation-dev61 dist/owner/lfc-thor-master-control-panel-0.1.0-dev.25.pyz
```

The Level 0 bench-check command requires a registered device-bound test session
and its existing encrypted exact operation recovery journal. Review the exact
committed release ID, sequence, manifest SHA-256, request ID and expiry. Queue
or reconcile only that request after explicit confirmation and fresh owner
step-up. A queued receipt is not CI dispatch, activation, or deployment.
Uncertain results retain the same ID; an untouched expired review is denied
before recording mutation intent. This is a synthetic development build.

## Historical matched native R14 development build (owner service dev.15; Windows13 / Android11)

For R14 native regression use the independently verified historical Foundation **dev.21** candidate and exact owner service **dev.15** artifact (see config native client pins and historical source). Do not build a mixed new native/old provider cohort; dev16 is not the current R14 native pin. No GitHub Actions, real data or production.

```sh
python scripts/build.py --output-dir dist/owner # from exact reviewed historical dev15 source
python scripts/build_windows.py --candidate /path/to/foundation-dev21 --provider dist/owner/lfc-thor-master-control-panel-0.1.0-dev.15.pyz --output-dir dist/win --mode windows --compiler /verified/llvm-mingw/bin/x86_64-w64-mingw32-clang++ --curl /path/to/verified-static-curl
python scripts/build_android.py --candidate /path/to/foundation-dev21 --provider dist/owner/lfc-thor-master-control-panel-0.1.0-dev.15.pyz --output-dir dist/android --mode apk --sdk /verified/android-sdk
python tests/windows_owner.py /path/to/foundation-dev21 dist/owner/lfc-thor-master-control-panel-0.1.0-dev.15.pyz
python tests/android_owner.py /path/to/foundation-dev21 dist/owner/lfc-thor-master-control-panel-0.1.0-dev.15.pyz /verified/android-sdk
python tests/owner_summary.py /path/to/foundation-dev21 /path/to/staff-dev22.pyz /path/to/reg-dev20.pyz --native
```

For the latest physical test use the coordinated Foundation R14 signed development cohort. Both native master apps import their own audience-bound private test profile, independently confirm the Pi certificate fingerprint, and enroll using their separate fresh synthetic owner proof. Current typed Server/Application/Database/Updates workspaces and encrypted exact operation recovery remain test-only. Do not install a staged test artifact.

## Development 0.1.0-dev.1 — Transaction 001

Working local diagnostic control service, independently verified Foundation dev.19 pin (exact source 167ef40e760854ca697d21e002858e77154753a5). No owner operations yet: both protected native apps and managed targets are later transactions. Only actual loopback TLS diagnostics under explicit test configuration; no production listener or real control privilege.

```sh
python scripts/build.py --output-dir dist
python tests/smoke.py /path/to/foundation-dev19-candidate
PYTHONPATH=src python -m lfc_owner --foundation-candidate /path/to/candidate --config config/example.json doctor
PYTHONPATH=src python -m lfc_owner --foundation-candidate /path/to/candidate --config config/example.json --test-tls-cert /path/to/test-cert.pem --test-tls-key /path/to/private-test-key.pem serve
```

Use a disposable test certificate for IP 127.0.0.1 and an owner-only key in a protected local directory. Never copy real keys into Git. The actual diagnostic endpoints are `/healthz` and `/readyz`; any management action, credential or unexpected route is denied. Source/package exact build, test TLS, readiness failure and tamper denial verified. See [001 evidence](docs/transactions/001-CONTROL_SERVICE.md). Next: explicit native owner identity and proof isolation; no production enrollment or deployment.

## Development 0.1.0-dev.2 — Transaction 002

Exact Foundation dev.20 separate owner-proof package. Explicit local owner fixture supports Windows and Android exclusive MFA proofs, device enrollment, scoped short sessions, step-up freshness, logout/revoke and management denial. Use `owner-fixture` instead of `serve` in the test TLS command above; it prints only temporary proof file paths and scoped org/event metadata. No real issuer or unmanaged action route. Run `python tests/owner_policy.py candidate` and `python tests/owner_identity.py candidate`; see [002 evidence](docs/transactions/002-OWNER_IDENTITY.md).

## Development 0.1.0-dev.3 — Transaction 003

Registered test target inventory and read-only status through the same scoped owner session. Three synthetic fixture target categories (server, application, database) expose actual bounded process memory/storage samples over independent loopback TLS endpoints; no real host/app/database discovery or management. Client can select only registered target UUIDs. Wrong certificate/service, incompatible version, unavailable target and wrong event are explicitly handled. Run `python tests/targets.py candidate`, `python tests/owner_identity.py candidate` and smoke/owner policy tests. [003 evidence](docs/transactions/003-TARGET_INVENTORY.md). Next: typed preview/approval and real isolated test process lifecycle.

## Development 0.1.0-dev.4 — Transaction 004

The isolated owner fixture now supports typed start, stop and restart for one disposable fixed heartbeat worker. Preview binds exact operation, scope, before-state and expiry; explicit fresh MFA approval and execution are separate commands. SQLite records transitions before action, stable-ID replay and crash-unknown reconciliation; guest/other client and arbitrary targets are denied. No real host service adapter, deployment or arbitrary shell. Run `python tests/server_actions.py candidate`, `python tests/owner_identity.py candidate`, and smoke/policy/targets tests. [004 evidence](docs/transactions/004-SERVER_ACTIONS.md). Next: isolated application and database lifecycle.

## Development 0.1.0-dev.5 — Transaction 004.01

Scoped server diagnostics expose actual managed-worker uptime/status and the most recent 25 redacted synthetic transition events, not raw logs or filesystem access. Typed configuration preview checks exact heartbeat and health timeout fields against test bounds, reports restart impact and produces a digest without applying any mutation. [004.01 evidence](docs/transactions/004.01-SERVER_DIAGNOSTICS.md). Next: application controls.

## Development 0.1.0-dev.6 — Transaction 005

The registered synthetic application now runs actual fixed, deterministic versioned zipapp candidates in a private test directory. Exact candidate SHA-256, before/current configuration and generation, expiry, restart impact and actor/device/session scope bind the preview. Separate approved execution starts the selected package, verifies its reported version/readiness and returns a durable audit receipt; a failed candidate restores the prior verified process. No arbitrary executable or real application deployment. Run `python tests/app_actions.py candidate` and `python tests/owner_identity.py candidate` plus existing server/targets/policy/smoke tests. [005 evidence](docs/transactions/005-APPLICATION_CONTROLS.md). Next: isolated database management.

## Development 0.1.0-dev.7 — Transaction 006

Registered synthetic SQLite owning fixture: bounded health/schema/size and backup status, exact AES-GCM encrypted snapshots, verified isolated restores (never overwrite or promote), and a checksummed additive migration requiring a matching current backup. Separate owner database scopes and durable preview/approval/execution audit. No SQL input, raw records, production database, credentials or path from the client. Foundation's existing recovery and migration components remain authoritative. Use the hash-locked Foundation CPython 3.12 Linux x86_64 dependencies in `requirements-offline-linux-x64.lock` (cryptography 50.0.0); obtain target-specific approved wheels separately for ARM. Run `python tests/db_actions.py candidate` and `python tests/owner_identity.py candidate` plus existing regression tests. [006 evidence](docs/transactions/006-DATABASE_CONTROLS.md). Next: dedicated owner native clients.

## Transaction 007 — Dedicated owner Windows client 0.1.0-dev.1

Actual x64 native Win32 GUI (independent of staff-only LFC-Windows), typed Windows-only owner API, async reads/previews and separate approval/execution, explicit exact receipt reconciliation. Only loopback test TLS with normal OS trust; no browser, production access or staff/attendee identity. The masked proof stays in memory by default; explicit remember/load/forget uses Windows Credential Manager under an owner/test/org/event/device label and never stores local session secrets. Enter synthetic fixture origin, org/event/device UUIDs and Windows owner proof, enroll/sign in, list registered targets, and copy their UUIDs into typed command fields. Previews use stable operation UUIDs; approve and execute show the exact preview separately. Use the provider fixture only.

```sh
python scripts/build_windows.py --candidate candidate --provider master-dev7.pyz --output-dir dist/win --mode windows --compiler /verified/llvm-mingw/bin/x86_64-w64-mingw32-clang++ --curl /path/to/verified-static-curl
python tests/windows_owner.py candidate master-dev7.pyz
python tests/windows_native_build.py candidate master-dev11.pyz /verified/llvm-mingw/bin/x86_64-w64-mingw32-clang++ /path/to/verified-static-curl
```

Exact dev.7 provider/contract and Foundation dev.20 pins. Use the archive SHA-256 in `config/windows-cross-toolchain.json` to verify the toolchain before extraction. [007 evidence](docs/transactions/007-WINDOWS_OWNER_CLIENT.md). Portable actual TLS and cross-build do not establish physical Windows GUI, Credential Manager or approved network acceptance. No official Authenticode or production release. Next: dedicated Android owner client.

## Transaction 008 — Dedicated owner Android client 0.1.0-dev.1

Separate application ID `lfc.owner.android`, standard API 26–35 Android platform controls, scrollable owner workspace and protected window. Default APK is disconnected; a separate explicit fixture APK embeds only the public synthetic TLS certificate, origin and scope UUIDs, never an owner proof. Android-specific owner proof/enrollment/session and exact typed server/application/database previews, separate approval/execution and exact receipt reconciliation; no offline privileged actions. Sign-out/background clears the screen and closes the short session best-effort. Optional test proof storage is AES-GCM authenticated using a separate non-exportable AndroidKeyStore key and scope-bound AAD; never shares ordinary staff/attendee storage and does not persist sessions.

```sh
python scripts/build_android.py --candidate candidate --provider master-dev7.pyz --output-dir dist/android --mode apk --sdk /verified/android-sdk
python scripts/build_android.py --candidate candidate --provider master-dev7.pyz --output-dir dist/fixture --mode apk --sdk /verified/android-sdk --test-fixture public-fixture.json
python tests/android_owner.py candidate master-dev7.pyz /verified/android-sdk
```

The exact fixture JSON accepts only `origin`, `org_id`, `event_id`, and `test_ca_file` (one public certificate PEM). The fixture service supplies separate Android proof files; enter only synthetic proof in the masked field. Actual Java TLS and API35 APK build are verified. [008 evidence](docs/transactions/008-ANDROID_OWNER_CLIENT.md). Physical phone/foldable, accessibility, AndroidKeyStore runtime, official signing and approved direct network acceptance remain pending. Next: owning provider summaries and cross-client integration.

## Development 0.1.0-dev.8 — Transaction 009.01

Dedicated read-only owner summary command consumes the exact Staff/Reg dev.20 owning APIs with independent service proofs loaded from owner-only fixture files. The native owner proof is never forwarded, and no cross-service database is read by the panel. Staff event/staffing/application counts and Reg registration/admission/signed synthetic reconciliation totals are minimized, exact-version and scope checked, fresh or explicitly unavailable; mismatched event reference revision/state is visibly partial. Use the optional protected `--test-summary-config` with explicit fixture-only origin/UUID/public certificate and separate proof filenames when running `owner-fixture`. See [009.01 evidence](docs/transactions/009.01-OWNER_SUMMARIES.md) and run `python tests/owner_summary.py candidate staff-dev20.pyz reg-dev20.pyz`. Exact Foundation dev.21. Previous native dev.1 clients stay pinned to independent dev.7; next transaction adds and tests summaries on both native interfaces.

## Transaction 009.02 — Native owner summary views (Windows/Android dev.2)

Both independent native owner clients now expose a typed read-only ecosystem summary and verify scope, per-provider readiness and explicit partial/unavailable state. Exact Master dev.8/contract 1.6.0 with Foundation dev.21. Actual portable C++ and Java clients consumed the same packaged Master + independent owning Staff/Reg test providers, verified 1001-minor-unit synthetic reconciliation and checked no stale finance response after a Reg outage. Existing test lifecycle commands remain available. [009.02 evidence](docs/transactions/009.02-NATIVE_SUMMARY_PARITY.md). Native files are development-only, physical target acceptance pending.

## Development 0.1.0-dev.9 — Transaction 010.01

Hardens the isolated server lifecycle API: exact preview now binds the actual worker generation as well as running/stopped state, so a second previously approved restart cannot blindly execute after the first restart returns to running. Exact concurrent same-ID replay returns one terminal receipt, separate native device/client approval denied, bounded parallel health probes tested, browser route denied. [010.01 evidence](docs/transactions/010.01-PARITY_HARDENING.md). Exact Foundation dev.21. Previous native dev.2 remains pinned to dev.8; next exact native dev.3 pin and distribution checks.

## Transaction 010.02 — Exact hardened owner native builds dev.3

Windows and Android native owner dev.3 clients pin exact Master dev.9 contract v1.7.0 and verify before/after worker-generation receipts in addition to exact operation/scope/digest. Both actual portable native workflows, same three-service TLS summary/partial tests and repeated byte-identical x64 PE/API35 APK builds passed. Previous dev.2/dev.8 rollback artifacts unchanged. [010.02 evidence](docs/transactions/010.02-NATIVE_HARDENED_PARITY.md). Next: signed test release packaging and coordinated updater; physical acceptance still pending.

## Transaction 011.01 — Exact signed owner test package

Pack the actual service dev.9, native owner EXE/APK dev.3 and exact LLVM license notice using `scripts/test_owner_package.py` (explicit `pack`, `verify`, `stage` commands). Separate disposable Ed25519 test manifest, exact reviewed commit/hash pins and independently supplied public-key verification; no silent install or official signing. `tests/owner_package.py` verifies exact files, protected staging and signature/member modification denial. [011.01 evidence](docs/transactions/011.01-OWNER_TEST_PACKAGE.md). Coordinated all-seven signed release/updater remains in Foundation; actual Windows/Android acceptance, key custody, approved network and production rollout still separate.

## Transaction 011.02 — Coordinated local development handoff

Exact owner service dev.9 and native dev.3 included in Foundation's signed local current seven-repository cohort, actual Linux x64 diagnostic startup and prior-set rollback verified by host-side updater. Disposable owner APK v2/v3 signature verification remains non-official and not an upgrade key. [011.02 evidence](docs/transactions/011.02-COORDINATED_HANDOFF.md). Local fixture development baseline reached; real Pi2 ARM/OS/network, protected device/peripheral acceptance, approved production adapters and Thor's final product acceptance are not yet complete.

**012.01 — owner-scoped updater status, service dev.10:** additive `update-status` owner session extension (native Windows/Android only), separate `owner.update.read` scope and registered fixed Foundation dev.25 host status TLS provider with a dedicated read proof. Strict redacted scope/time/schema validation, busy/unavailable without stale data, no host credentials passed to native clients and no activation route. Existing dev.9 service/native dev.3 signed fixture references remain immutable until the new client build is validated. [012.01 evidence](docs/transactions/012.01-OWNER_UPDATE_STATUS.md).

**012.02 — native owner update status, dev.4:** Windows x64 EXE and dedicated Android APK now expose an authenticated read-only Host updater status screen. Both independently pin the exact owner service dev.10, byte-identical base contract 1.7.0 and update extension 1.0.0; validate/render only the scoped fresh redacted envelope, committed/pending state and manual gate; no stale fallback, credentials, live-health claim or installation action. [012.02 evidence](docs/transactions/012.02-NATIVE_UPDATE_STATUS.md). Default APK remains disconnected; official signing, native OS installation and physical test acceptance remain separate.

**012.03 — independently signed native update-offer checks, owner dev.5:** both owner clients include exact Foundation dev.27 P-256 receipt/source adapters, separately pinned from the unchanged service dev.10/base contract. Windows CNG/WinHTTP and Android JCA independently inspect a configured fixed test owner lane; version/sequence and fixture baseline are displayed, no executable fetched or installed. Default build has no configured update channel. [012.03 evidence](docs/transactions/012.03-NATIVE_SIGNED_OFFER.md).

**012.04 — explicit owner Android test APK staging, owner Android dev.6:** exact Foundation dev.28 shared staging core, signed owner lane only, caller-owned private immutable directory and separate explicit typed action after owner session. No automatic artifact download, install, launch or official signer claim. Owner Windows dev.5 remains unchanged; [012.04 evidence](docs/transactions/012.04-OWNER_ANDROID_TEST_STAGE.md).

**012.05 — Android owner runtime private test profile and target workspace, developer client dev.7:** launch exposes the owner-only server/application/database workspace and explicit signed profile import rather than requiring a new APK for each Pi. Independently confirmed private CA fingerprint, exact owner-Android audience/device/org/event and latched monotonic lifetime; attendee/staff/Windows proof or profile not accepted. Import is process-local, no automatic connection or global trust installation. Verified owner session now loads typed registered targets into a selectable list instead of requiring manually typed UUIDs; approval/execution still uses the exact reviewed preview and provider MFA. Existing optional AndroidKeyStore proof storage stays scoped, no deletion on profile switch. [012.05 evidence](docs/transactions/012.05-OWNER_ANDROID_BENCH_PROFILE.md). Windows dev.5 and owning service dev.10 remain unchanged; connected Pi owner fixture is a separate integration task.

**013.01 — explicit local synthetic owner proof renewal, service dev.11:** owner fixture may be started with an explicitly chosen private, empty local `--test-proof-directory`. Separate Android and Windows proof files start in that directory; owner may create a private empty `refresh-android` or `refresh-windows` marker to request a new short-lived synthetic proof for that lane only. The old proof is revoked; reconnect with the new proof. No automatic MFA freshness extension, public refresh endpoint, production credential or trigger from HTTP. Invalid file or symlink denied, only own generated proof files can be rotated/removed, bounded renewal rate/count. Existing owner native dev7 and Windows dev5 contracts remain unchanged. [013.01 evidence](docs/transactions/013.01-LOCAL_OWNER_TEST_PROOF_RENEWAL.md).

**013.02 — connected private owner Windows workspace, native dev.6:** import signed public `owner-windows.json` and independently type Pi's full CA SHA-256. Separate exact owner-only profile/device/org/event, private TLS1.3 trust and scoped routes from Foundation34; no system CA changes or security bypass. Refresh owner test proof using the protected local owner fixture marker, then sign in. Registered targets are populated from the service; stable operation UUID generator, exact preview/approval/execute/reconcile, unresolved operation protection and explicit signout decision. No saved proof for dynamic test profile; proof/session cleared on profile expiry. Owner service dev.11 remains unchanged, exact provider and contract pinned. Native EXE is test only, no browser or production. Physical Windows Schannel/LAN acceptance pending. [013.02 evidence](docs/transactions/013.02-WINDOWS_PRIVATE_CONNECTED_WORKSPACE.md).

**013.03 — Pi 2 ARMv7 CPython 3.13 status compatibility, owning service dev.12:** the exact redacted Foundation status contract now accepts the observed ARM313 signed host lane, without changing its schema, cached/unavailable semantics, dedicated read proof, owner scope, freshness or no-live-health/no-install gate. Actual isolated Foundation34 host journal activation, separate TLS status provider and two native owner sessions passed on x64 CPython with ARM lane simulated; physical Pi updater still must run. Exact historical Foundation21 owning runtime remains pinned. [013.03 evidence](docs/transactions/013.03-PI2_UPDATE_STATUS_LANE.md).

**013.04 — owner native Pi ARM313 compatibility and typed Android control workspace:** owner Windows dev.7 and Android dev.8 consume exact dev12 control service and recognize the explicit ARMv7 CPython3.13 read-only host journal; exact Foundation29 Windows metadata sources. Android now groups Overview/Servers/Applications/Databases/Updates, selects registered targets and actual service-returned candidate hashes/backup IDs, renders redacted event/finance totals without cached zeros, and requires explicit exact approval/execute. A separate scoped AndroidKeyStore AES-GCM journal durably preserves operation/digest/target/actor and reviewed summary before approval or execution; recover on fresh same-device proof, retain unresolved and terminal states, and clear only when a new explicit preview follows terminal receipt. Windows retains native target/preview/unknown guard; persistent Android journal is not a claim of Windows persistent recovery. No real privilege, production or Actions; physical app and Pi acceptance pending. [013.04](docs/transactions/013.04-NATIVE_ARM313_OWNER_WORKSPACES.md).

**013.05 — durable Windows owner operation recovery:** Windows dev.8 requires an independent user-scoped DPAPI-encrypted Credential Manager journal before approval or execution. Reopen the exact scoped operation/actor/digest after a fresh same-device owner proof; lost acknowledgement, corrupted or unwritable journal and unknown receipt cannot create replacement mutations. Terminal records remain until a new explicit operation is reviewed. The proof vault remains separate; sign-out/forget proof never deletes recovery. Portable actual provider TLS recovery and repeated native x64 PE cross-build passed; Windows OS Credential Manager and device/LAN testing remain open. [013.05 evidence](docs/transactions/013.05-WINDOWS_OWNER_RECOVERY.md).

**013.06 — signed owner Windows test EXE staging:** dev.9 pins the exact Foundation dev.36 shared verifier/private store, adds a separate explicit staging command, and keeps the default channel disconnected. Only the receipt-bound TEST file can be staged; no launch, installation, privilege, official signing or provider change. Durable owner recovery remains required. Actual local TLS staging and native cross-build verification passed; physical OS storage/LAN pending. [013.06 evidence](docs/transactions/013.06-WINDOWS_NATIVE_STAGE.md).

**013.07 — Windows owner control workspace parity:** dedicated Overview, Servers, Applications, Databases and Updates categories; registered target kind filters, provider-returned release and snapshot choices instead of manually typed identifiers, human-readable scoped staff/registration/synthetic finance summary and exact recovery confirmation. Freshness and consistency checks, unavailable lanes never infer zero. Actual typed TLS workflow and recovery, actual paid summary/partial on Staff/Reg dev20 and repeat x64 cross-build passed. Provider dev12 and Android dev8 unchanged; physical GUI acceptance pending. [013.07 evidence](docs/transactions/013.07-WINDOWS_TYPED_WORKSPACE.md).

**013.08 — signed private owner update offers:** owner Windows dev.11 and Android dev.9 pin exact Foundation37 v2 profile/offer source. Imported verified owner profile binds the separate public signed test channel and cohort; check/stage controls use synthetic dev.0 baseline, no owner proof on update route, no fallback on v1/expired scope, and no installation or launch. Dedicated owner control and encrypted operation journals remain unchanged. Actual provider TLS/recovery, exact signed stage, portable v2 and repeated native EXE/APK builds passed; physical OS and private LAN acceptance pending. [013.08 evidence](docs/transactions/013.08-PRIVATE_OWNER_NATIVE_OFFERS.md).

**013.09 — Owner summary Staff21 compatibility:** exact Staff dev.21 aggregate contract and artifact pin, Reg dev.20 unchanged. Owner service dev.13 preserves native session/update contract and owner-only authority. Actual scoped summary TLS, version/reference alignment, paid synthetic aggregates, outage without stale fallback and privacy pass. See [013.09 evidence](docs/transactions/013.09-STAFF21_SUMMARY_COMPATIBILITY.md).

**013.10 — Native owner client compatibility recheck:** Windows11 and Android9 retain identical executable/unsigned APK bytes while exact build pins advance to owner service dev.13. Both portable clients tested actual ready and partial same-event summaries from Staff21/Reg20; no new enrollment, native signing or installation. [013.10 evidence](docs/transactions/013.10-NATIVE_OWNER13_PIN.md).

**013.11 — bounded test host diagnostics:** owner service dev.14 adds a scope-bound, read-only OS-visible host sample to existing registered server diagnostics. Linux architecture, logical CPUs, memory, fixture filesystem, OS uptime, 1/5/15-minute load; separate from synthetic managed worker status. No host identity or arbitrary system access. Actual authenticated owner TLS scope and missing/malformed sample denial. [013.11 evidence](docs/transactions/013.11-TEST_HOST_DIAGNOSTICS.md).

**013.12 — readable native host diagnostics, Windows12 / Android10:** both owner clients show the registered synthetic worker state, maintenance/configuration, recent redacted operations, and OS-visible test host architecture, logical CPUs, memory, filesystem, uptime and load. Strict scoped/fresh typed rendering; unavailable means no cached data. Exact owner14 host extension pin; no new command, host identity, shell, install, write or privilege. [013.12 evidence](docs/transactions/013.12-NATIVE_HOST_DIAGNOSTICS.md).

**013.13 — exact Staff22 owner summary compatibility:** owner service dev.15 advances the Staff aggregate version and artifact pin; Reg20 and host diagnostics contract unchanged. Actual packaged Staff22/Reg20 scoped summaries and outage/partial response without stale data. [013.13 evidence](docs/transactions/013.13-STAFF22_SUMMARY_COMPATIBILITY.md).

**013.14 — exact owner15 native compatibility:** Windows12 and Android10 retain identical native binaries while exact service build pins advance to owner15 and Staff22/Reg20 aggregate. Actual independent portable ready/partial summary and native unsigned rebuild byte equality. [013.14 evidence](docs/transactions/013.14-NATIVE_OWNER15_PIN.md).

**013.15 — readable typed application and database status, Windows13 / Android11:** actual owner-selected registered synthetic app status (worker health, current verified release, configuration/interval, generation, exact candidate hashes) and database status (SQLite schema and integrity, size, encrypted backup metadata/freshness, isolated restore count). Strict exact report validation, bounded choices disabled when unhealthy or expired, 30s candidate/backup selection, refresh before a new preview. Provider-local scope, step-up, stable exact approval/execution and protected operation recovery remain authoritative. Existing owner15 service and host diagnostics unchanged. [013.15 evidence](docs/transactions/013.15-NATIVE_RESOURCE_STATUS.md).

## 014.01 — Registered owner device connector (service dev.16)

[014.01 evidence and operator setup](docs/transactions/014.01-BOUND_OWNER_DEVICE_CONNECTOR.md). New exact Foundation52 signed development runtime pin; optional `owner-device-fixture` requires a locally approved private P-256 public-key/IPv6 inventory, an explicit ULA test bind (or ::1 denial test), separate external test TLS certificate/key, and the owning identity/session/MFA/preview/approval rules. No legacy fallback on that listener and no web master. Current R14 binaries and native pin remain dev15; updated native connection and OS key enrollment pending.

## 014.02 — Android registered device setup and bound connection (Android dev12)

New native build targets exact owner16 service and verified Foundation52 runtime with Foundation53 shared signer source pin. Build/test commands in [014.02 evidence](docs/transactions/014.02-ANDROID_BOUND_OWNER_CONNECTION.md). Prepare the device's P-256 public enrollment record in Android, locally approve key and ULA IPv6 on the owner test fixture, export a public profile via `scripts/export_bound_profile.py`, confirm independent CA fingerprint and connect using the current synthetic MFA proof. Tested portable TLS with real owner16 and simulated approved IPv6 peer; compiled reproducible API35 unsigned APK. Physical Android KeyStore/actual network, Windows bound parity and new signed integrated test cohort remain pending. Historical R14 signed native programs remain separate.

```sh
python scripts/build_android.py --candidate /path/to/foundation52 --provider /path/to/owner16.pyz --output-dir dist/android12 --mode apk --sdk /path/to/sdk35
python tests/bound_owner_android.py /path/to/foundation52 /path/to/owner16.pyz
python tests/android_owner.py /path/to/foundation52 /path/to/owner16.pyz /path/to/sdk35
```

## 014.03 — Windows registered owner device (Windows dev14)

Exact owner16/Foundation52 service pin; new CNG key setup, public record/actual detected ULA addresses, independently verified registered profile import, strict TLS1.3 and exact request signature. [014.03 evidence](docs/transactions/014.03-WINDOWS_BOUND_OWNER_CONNECTION.md). Use current Android12 and Windows14 code with owner16 only after a fully verified new test cohort; old R14 remains immutable. C++ actual portable bound-service TLS and reproducible native EXE verified locally, physical Windows/CNG/IPv6 still pending.

**014.04 — common owner service runtime, dev.17:** the owner-only control service independently pins the original signed Foundation dev.55 development candidate and exact Staff dev.23/Reg dev.21 summary artifacts/contracts. Actual paid synthetic aggregate, exact organization/event, stale/unavailable provider denial, privacy, registered device and exact IPv6 request-bound proof, preview/approval/execute/reconcile and local proof renewal pass. Current native apps still require explicit matched repin/build before using service17. No browser owner controls or real privileges. [014.04 evidence](docs/transactions/014.04-COMMON_OWNER_RUNTIME.md).

**014.05 — matched common-runtime native owner clients:** owner Windows dev.15 and owner Android dev.13 independently pin reviewed owner17 and its exact Foundation55 candidate, with unchanged owner session and registered-device proof contracts. Native cross-builds and actual local portable TLS, wrong audience/CA/peer, aggregate ready/partial, application/database views and encrypted operation recovery pass. Physical owner key custody/IPv6 devices, official signing and production control remain gated. [014.05 evidence](docs/transactions/014.05-COMMON_NATIVE_OWNER.md).

**015.01 — Round 2 disposable database lifecycle, owner-service dev.18:** existing fixture backup, additive migration and isolated restore plus explicit create (only absent), fixed synthetic update, baseline reset and logical delete (private quarantine). Reset/delete require a current-generation content/schema-exact encrypted backup no more than five minutes old, verified through isolated recovery before the source changes. Every command uses the existing scoped preview, fresh MFA approval, digest-bound execution and audit ledger. Status never recreates an absent source. This is the single synthetic test fixture only: no real application database, arbitrary SQL/path, production or physical-device claim. Existing native dev.15/13 remain pinned to owner17 until a separate matched client build. [015.01 evidence](docs/transactions/015.01-ROUND2_TEST_DB_LIFECYCLE.md).

**015.02 — Round 2 native disposable database lifecycle (local review candidate):** Windows dev.16 and owner Android dev.14 expose create/update/reset/delete in the Databases category, alongside backup/migration/isolated restore. Exact snapshot selection for reset/delete expires after 30 seconds; the service independently checks fresh current backup and owner approval. Absent source is explicitly shown without reporting it as healthy. No production database or unguarded operation. The provider pin must name the verified remote dev18 source before external distribution.

**015.03 — Round 2 common runtime:** current owner backend dev.19 pins the exact signed Foundation57 plus independently reviewed Staff25/Reg22 summary contracts. Actual same-event TLS paid synthetic aggregate, cross-realm denial, and outage-without-stale, database lifecycle, worker/app rollback, IPv6 request proof and package readiness passed. [015.03 evidence](docs/transactions/015.03-COMMON_RUNTIME_HR.md). Level 0 update and device control expansion follows.

**015.04 — Native owner dev.19 alignment:** exact backend and contract pins; actual paired test TLS application/database workflow, recovery, bound owner device proof, cross-provider summary and partial outage tests on both native portable clients. Exact x64 EXE and unsigned APK reproduced with pinned tools. [015.04 evidence](docs/transactions/015.04-NATIVE_CURRENT_COHORT.md). No physical device or production acceptance.

**Round 2 Level 0 — registered device administration (local service candidate dev.20):** optional local-only adapter accepts separately operator-approved candidate P-256 key/ULA IPv6 records. Exact request proof, scoped owner session, fresh MFA, preview/approve/execute, durable operation audit, inventory generation and terminal replays gate additions and removals. Removal revokes the selected synthetic device and its active sessions; no self-removal or last-audience removal through this adapter. No remote enrollment from caller-supplied keys, physical device changes, production, or bypass of existing proof scope. Native/HTTPS exposure requires a separate explicit Foundation owner-command compatibility extension; existing native provider pins remain unchanged.

**015.06 — Independent manual production-target simulator:** separately selected website, ordinary Android, staff Windows and main-server plans use exact independently trusted signed local releases, dependency preflight, affected-target reporting, fresh owner-bound approvals, audited target-specific state, failure retention and exact selected rollback. [015.06 evidence](docs/transactions/015.06-ROUND2_MANUAL_PROMOTION_LOCAL.md). No actual production connections or native Level 0 route exposure yet.

**015.07.01 — exact rollback destination projection:** [evidence](docs/transactions/015.07.01-ROLLBACK_PROJECTION.md). A signed immutable rollback release is separately listed from candidate and installed release for each target. Native clients must use matching exact provider artifact and plan; old native pins remain unchanged until the reviewed client integration.

**015.08 — Master Windows and Android bound Level 0:** [Windows](docs/transactions/015.08-WINDOWS_LEVEL0.md) | [Android](docs/transactions/015.08-ANDROID_BOUND_LEVEL0.md). Both select independently verified current eligible devices and separate release targets; fresh exact before/candidate/rollback plan, registered-key proof, typed preview/approval, and mandatory protected operation recovery. No production activation or physical device acceptance.

**015.09 — exact Foundation59/Staff28/Reg24 owner summary runtime:** existing owner session, proof, Level0, summary and update-status contracts stay unchanged. [Evidence](docs/transactions/015.09-ATTENDANCE_COMMON_RUNTIME.md).

**015.10 — matched Owner23 native controls:** [Evidence](docs/transactions/015.10-EXACT_OWNER23_NATIVE_PINS.md). Master Windows18 and dedicated Android16 exact reviewed provider pin and unchanged bound-only semantics.

**015.11 — bound-only early bench check:** [Evidence](docs/transactions/015.11-BOUND_BENCH_CHECK.md). Fresh owner queue proof, scoped exact manifest review, dedicated host-loopback TLS, durable audit and same-ID receipt reconciliation. No CI dispatch or release activation. Native integration follows.

**015.12 — native bound bench check clients:** [Evidence](docs/transactions/015.12-NATIVE_BENCH_CHECK.md). Windows19 and Android17 exact test-only controls and encrypted same-ID recovery, with no unbound or production route.


**015.13 — exact Owner25 common runtime:** [Evidence](docs/transactions/015.13-FOUNDATION61_COMMON_RUNTIME.md). Exact Foundation61/Staff31/Reg26 service and summary repin; bound-only wake, typed Level 0, owner authorization and disposable database lifecycle unchanged. Native provider repins and physical acceptance remain separate.


**015.14 — matched Owner25 native pins:** [Evidence](docs/transactions/015.14-EXACT_OWNER25_NATIVE_PINS.md). Windows19 and Android17 use exact reviewed service25 and Foundation61 runtime without new native commands or changes to the independently pinned Foundation60 proof and historical transport/update sources.

**015.15 — current common F62 summary runtime:** independently reviewed Staff32/Reg27 minimized summary contracts. No new owner authority and no Staff role changes in Master. Earlier exact native offer bytes remain independent. No Actions or deployment.

**015.16 — exact Round 3 pairing cohort runtime:** Foundation65, Staff33 and Reg28 verified summary pins with unchanged minimized contract fields/owner API and registered-device authority. Actual packaged summary, owner Level 0 synthetic promotion and device actions, database/worker rollback and bound request/bench-check tests passed. [Evidence](docs/transactions/015.16-ROUND3_PAIRING_RUNTIME.md). Native pin alignment follows as separate verification.

**015.17 — exact Owner27 native pins:** [Evidence](docs/transactions/015.17-EXACT_OWNER27_NATIVE_PINS.md). Native Windows19/Android17 metadata now matches reviewed Owner27; all four native/portable builds remain byte-identical. No new owner authority or physical approval.

**015.18 — exact Reg29 owner summary alignment:** [Evidence](docs/transactions/015.18-REG29_OWNER_SUMMARY_RUNTIME.md). Foundation65/Staff33 retained, exact Reg29 minimized aggregate and owning scopes verified actual TLS; service dev28 reproducible. Ordinary account data never enters Master. Existing native pin alignment and physical acceptance follow; no Actions or deployment.

**015.19 — exact Owner28 native provider metadata:** [Evidence](docs/transactions/015.19-EXACT_OWNER28_NATIVE_PINS.md). Windows19 and Android17 align to the reviewed new owner summary runtime; separate Master authority, exact native contract and existing device gates remain.

**015.20 — persistent registered owner TEST status login:** [Evidence and local setup](docs/transactions/015.20-REGISTERED_OWNER_STATUS_LOGIN.md). Stable independently pinned local owner profile, device-key/ULA challenge, synthetic password/TOTP and restart-safe replay/lockout; dedicated read-only status listener and short exact-device proof, not permanent bearer. Native sign-in and actual host wiring/physical acceptance follow separately.

**015.21 — registered owner stable public device profiles:** [Evidence](docs/transactions/015.21-REGISTERED_PUBLIC_DEVICE_PROFILE.md). Exact independent local trust pins and per-device public records without access token, password/MFA secret or TLS private key; existing registration preserved. Native import/login and actual device acceptance pending.

**015.22 — Android registered owner status client:** [Evidence](docs/transactions/015.22-ANDROID_REGISTERED_STATUS_CLIENT.md). Android18 exact Owner30 public trust and fresh P-256/MFA login, dedicated read-only status, no persistent credential or management controls. Actual portable TLS and deterministic APK builds passed; physical acceptance pending.

**015.23 — Windows registered owner status client:** [Evidence](docs/transactions/015.23-WINDOWS_REGISTERED_STATUS_CLIENT.md). Windows20 matches Owner30 with persistent public-only profile, fresh device-key MFA, read-only status and no native management controls; actual portable TLS and deterministic x64 native builds passed. Physical acceptance pending.

**015.24 — exact Staff36/Reg30 owner summary:** [Evidence](docs/transactions/015.24-STAFF36_REG30_OWNER_SUMMARY.md). Owner31 minimized aggregate and registered status contracts verified; native clients and signed host remain independently pinned.

**015.25 — exact Owner31 native pins:** [Evidence](docs/transactions/015.25-EXACT_OWNER31_NATIVE_PINS.md). All four unchanged native/portable binaries rebuilt; registered owner status login remains read-only. No physical acceptance.

**015.26 — optional registered TEST bench check:** [Evidence and local review options](docs/transactions/015.26-REGISTERED_TEST_BENCH_CHECK.md). Owner32 keeps default status-only access and adds an explicitly reviewed separate private wake lane with fresh owner MFA, exact P-256 request, pinned config/CA, scope-bound single-writer ledger and same-ID queue receipt. No CI dispatch, activation or general management. Current native clients and signed host remain independently pinned pending separate revalidation.

**015.27 — Android19 registered TEST early check:** [Evidence](docs/transactions/015.27-ANDROID_REGISTERED_TEST_CHECK.md). Restricted persistent profile, exact optional review/queue, fresh MFA, encrypted same-request recovery, status retained and no general management. Owner32 exact pin; default status-only host still denies check. Actual SDK and portable TLS passed, no physical device acceptance.

**015.28 — Windows21 registered TEST early check:** [Evidence](docs/transactions/015.28-WINDOWS_REGISTERED_TEST_CHECK.md). Exact Owner32 and matching Android19 restricted check flow, explicit confirmation, fresh MFA and separate DPAPI recovery. Actual portable TLS and repeat x64 GUI builds pass. No general registered management, actual physical acceptance or release activation.

**015.29 — exact Staff37/Reg31 owner summary:** [Evidence](docs/transactions/015.29-STAFF37_REG31_OWNER_SUMMARY.md). Owner33 keeps existing registered status and explicitly reviewed TEST wake contracts, with verified privacy-minimized aggregate and unchanged authorization. Native pin alignment follows.

**015.30 — matched Owner33 native metadata:** [Evidence](docs/transactions/015.30-EXACT_OWNER33_NATIVE_PINS.md). Master Windows21/Android19 unchanged exact native and portable bytes verified against Owner33; prior registered status and optional reviewed TEST wake authority remain separate.

**015.31 — optional registered TEST host diagnostics:** [Exact review and evidence](docs/transactions/015.31-REGISTERED_HOST_DIAGNOSTICS.md). Owner34 read-only approved host OS sample under registered P-256/MFA/peer-bound session; default scope remains denied and no worker health or management claim. Native UI follows separately.

**015.32 — registered native TEST host resources:** [Evidence](docs/transactions/015.32-REGISTERED_NATIVE_HOST_DIAGNOSTICS.md). Master Android20/Windows22 optional read-only scoped OS sample; no worker health or management claim, existing early check still separate. Actual native builds and portable TLS pass.

**015.33 — exact Staff37/Reg32 owner summary alignment:** [Evidence](docs/transactions/015.33-REG32_OWNER_SUMMARY.md). Owner35 independently pins reviewed Reg32 aggregate version; no owner recovery data or new scope. Actual packaged summary and registered diagnostics pass; selected migration and native alignment remain separate.

**015.34 — exact Staff38/Reg33 owner summary:** [Evidence](docs/transactions/015.34-STAFF38_REG33_OWNER_SUMMARY.md). Owner36 aligns provider version enums only, exact actual aggregate and registered scope regression. No recovery data or privileged authority. Native alignment and selected migration follow.

**015.35 — matched Owner36 native metadata:** [Evidence](docs/transactions/015.35-EXACT_OWNER36_NATIVE_PINS.md). Master Windows22/Android20 immutable native and portable bytes rebuilt with exact Owner36, actual aggregate and registered diagnostics/wake scope verified. Physical device and selected migration remain separate.

**015.36 — independently reviewed registered TEST reports (Owner37):** [Separate scope and exact signed local relay evidence](docs/transactions/015.36-REGISTERED-TEST-REPORTS.md). Fixed typed read-only report view, independent report config, exact profile/host/CA binding and strict native-safe response; default deny and existing status unchanged. Native report controls/pins follow separately.

**015.37 — registered native TEST outcomes:** [Exact Owner37 and Windows23/Android21 evidence](docs/transactions/015.37-REGISTERED-NATIVE-TEST-REPORTS.md). Both native registered GUIs offer the separately enabled bounded redacted report view, strict fresh response validation, no cached history or management authority. Existing physical kit remains immutable; new development cohort follows separately.

**015.38 — actual selected TEST history witness:** [Native regression and exact rollback/activation evidence](docs/transactions/015.38-ACTUAL-SELECTED-UPDATE-HISTORY-WITNESS.md). Existing Owner37/Windows23/Android21 bytes remain exact; both native protocol probes show real signed local rollback and activation outcomes, default report scope remains denied. Evidence only; no physical update or production.

**015.39 — registered TEST owning-store inventory (Owner38):** [Exact separate scope and signed selected host witness](docs/transactions/015.39-REGISTERED-TEST-STORE-INVENTORY.md). Fixed redacted three-owner store integrity/migration/size view, fresh registered P-256/MFA session, independent capability and TLS scope; no raw records, operations, live health or native UI change.

**015.40 — Master native TEST owning-store inventory:** [Windows24/Android22 exact build and local signed proof](docs/transactions/015.40-REGISTERED-NATIVE-STORE-INVENTORY.md). Separate read-only database view, exact native transport scope, actual reproducible unsigned EXE/APK, portable TLS and SDK update eligibility. Physical and owner-held signing separate.

**Round 4 Master service dev.40 successor:** exact unsigned Foundation67, Staff40 and Registration36 inputs; reviewed owning summary contracts change only provider-version enums. Historical native service pins remain intact until separate successor native builds. Source-only disposable TLS checks do not establish package signing, actual device acceptance, credentials or Tower deployment.

**Round 4 Master Android dev.25 successor:** independent owner package lfc.owner.android, versionCode 25 and exact Master40/Foundation67 dependency pins. Prior Master39 identity, report and inventory contract bytes unchanged. The existing authorized legacy TEST offer check compares the app’s installed version name and full version code, reports observation and expiry times and distinguishes newer, same and older version labels without treating them as APK signer admission. Bound/registered owner update authority and noninstalling receipts remain unchanged. Actual native compile, signing, approved Tower connection and physical acceptance remain separate.
