# Raw review of plan-v3: Astra

Reviewer: `gpt-6.2-astra` at high effort, read-only sandbox. Run on 2026-12-06, 4 min 49 s, exit 0.
Subject: `docs/pqc/plan-v3.md` at commit ca5732e. This file is the reviewer's final answer, unedited
except that machine paths were made relative. The verdict on each finding is in `review-v3-council.md`.

---

## Findings

1. **Severity — blocker. Recovery fails when the owner follows the runbook in order.**  
   **Where —** `docs/pqc/plan-v3.md:324`, `docs/pqc/plan-v3.md:394`.  
   **What goes wrong —** Immediately after `init`, there is a recipients list but no encrypted scope. The runbook calls `recovery init` next. With today’s behavior, that writes the locked recovery file, appends its recipient, then fails to re-encrypt the nonexistent file. A retry sees an enrolled recovery key and refuses. The owner has a partially configured store and no successful recovery test.  
   **Evidence —** Read it at `libexec/fastsecrets/fastsecrets-init:121`, `libexec/fastsecrets/fastsecrets-recovery:98`, `libexec/fastsecrets/fastsecrets-recovery:139`, and `libexec/fastsecrets/fastsecrets-edit:222`. The recovery test explicitly fails on zero files at `libexec/fastsecrets/fastsecrets-recovery:82`.  
   **Confidence —** High.  
   **Fix —** Support enrollment on an empty store. Confirm the saved passphrase against the saved key file, commit its public recipient, and require the first scope write to include it. Repeating `init` must resume with that same recipient. Make the exact section 7 sequence a release test.

2. **Severity — blocker. “Recovery present” can pass while the offline key cannot recover the data.**  
   **Where —** `docs/pqc/plan-v3.md:215`, `docs/pqc/plan-v3.md:317`, `docs/pqc/plan-v3.md:363`.  
   **What goes wrong —** An enrolling machine with access to only some scopes can report success. A later scope can omit recovery altogether. Adding recovery to 41 existing recipients exceeds the stated cap. An interruption can leave env data enrolled while logins retain their former recipients. Worse, a misplaced `# recovery` comment can make a second machine look like the offline recipient when choosing the default destination for a website password.  
   **Evidence —** Read it at `libexec/fastsecrets/fastsecrets-recovery:112` and `:140` for scope selection and partial updates, `libexec/fastsecrets/fastsecrets-edit:430` for the separate login rewrite, `libexec/fastsecrets/fastsecrets-verify:165` for the comment-only check over locally readable scopes, and `libexec/fastsecrets/fastsecrets-login:19` for the login-routing decision. `README.md:344` allows new scopes through a manually created recipients file.  
   **Confidence —** High.  
   **Fix —** Record the exact recovery public key once. Require it on every subsequent scope write and use its identity for login routing. Preflight every scope, cap, and write permission before changing anything. Verify the proposed env and login ciphertexts with the recovered identity before publishing. Report incomplete coverage explicitly, and support retry with the existing offline file.

3. **Severity — blocker. The refusal instructions can leave a 0.x user with an incomplete export and no indication of what was lost.**  
   **Where —** `docs/pqc/plan-v3.md:333`, `docs/pqc/plan-v3.md:394`.  
   **What goes wrong —** Bare `fastsecrets export` exits with usage. Installing 0.6.0 at the installer’s default prefix need not change which binary a Homebrew or cargo user runs. Even a successful export silently skips files the machine cannot open and omits run-only marks. The raw decryption example covers only `.env.age`. The move command assumes the default store, and the restore step omits `--logins`. Following the text can leave passwords behind or restore a run-only credential as printable.  
   **Evidence —** Read it at `install.sh:22`, `libexec/fastsecrets/fastsecrets-export:14` and `:48`, `libexec/fastsecrets/_fastsecrets-export-write:47`, `:53`, and `:64`, and `libexec/fastsecrets/fastsecrets-edit:23`.  
   **Confidence —** High.  
   **Fix —** Give a verified, side-by-side 0.6.0 invocation by absolute path. Show how to recover both file kinds with the appropriate old identity and, for chip keys, the matching machine and plugin. Use the actual old store path and an unused backup destination. Inventory each scope, preserve its recipients and policy metadata, and verify restored coverage on the new store before deleting the temporary plaintext. A spreadsheet alone is insufficient for that check.

4. **Severity — blocker. A policy refusal can become a successful partial read.**  
   **Where —** `docs/pqc/plan-v3.md:291`, T2, T9.  
   **What goes wrong —** A valid requested name alongside a prohibited file can still be returned if the validator uses the existing “unreadable” result. Login lookup, export, and load also suppress decryption failures. A warm index can answer without inspecting a particular header, and `get --copy` can return a keychain value without opening any ciphertext. Testing one bad file through native `get` misses these paths.  
   **Evidence —** Read it at `src/decrypt.rs:89`, `:115`, `:128`, `:131`, and `:166`. Only `Outcome::Refused` makes the whole request fail at `src/lib.rs:297`. See the warm path at `src/lib.rs:304`, index binding at `src/index.rs:26`, keychain route at `libexec/fastsecrets/fastsecrets-get:155`, and swallowed errors at `libexec/fastsecrets/fastsecrets-login:111` and `libexec/fastsecrets/fastsecrets-load:262`.  
   **Confidence —** High.  
   **Fix —** Remove delegation. For each ciphertext being inspected, de-armor once, bound and validate the complete header on those same bytes, then call the decryptor at `src/decrypt.rs:131`. Reserve a distinct fatal policy result and propagate it through every helper. Version the index and bind cached validation to the file set and policy. Require evidence of a validated current store before serving its keychain cache. Test a good requested name plus a violating file, warm and cold, with empty stdout, no child launch, and no cache changes.

5. **Severity — blocker. A marker and a shared `VERSION` file do not protect the upgrade boundary.**  
   **Where —** D9, D12, W4, T9, T15.  
   **What goes wrong —** The tarball installer replaces helpers individually, then the binary. The cargo updater replaces the binary first, then extracts helpers, with `VERSION` first in that extraction. An interruption can leave `VERSION` matching the binary while individual helpers are old. The hourly job invokes a helper directly. An old process knows nothing about `format`, and the existing lock acquisition itself can change the store before refusal. A missing marker also cannot distinguish an old store, a damaged new store, and an incomplete clone.  
   **Evidence —** Read it at `install.sh:99`, `src/handoff.rs:127` and `:200`, `libexec/fastsecrets/fastsecrets-update:107`, `:121`, and `:129`, `libexec/fastsecrets/fastsecrets-sync:96`, `:115`, and `:134`, and `libexec/fastsecrets/_fastsecrets-lib:361`. Native reads currently check the identity before the store at `src/lib.rs:457`, so a newly upgraded user without a new key can get the wrong diagnosis first.  
   **Confidence —** High.  
   **Fix —** Install complete versioned helper directories and select one from the binary. Route scheduled jobs through a stable front door and retire the old job during cutover. Give the fresh store and state distinct defaults so an old default-path process cannot operate on them. Check the exact supported marker before key lookup, locking, pulling, sealing, or cache use. Allow explicit initialization of an empty destination only. Test interrupted installs in both orders and direct Homebrew, cargo, and tarball upgrades with an existing job.

6. **Severity — blocker. The release workflow can distribute the candidate through stable channels.**  
   **Where —** `docs/pqc/plan-v3.md:343`, W8, U12.  
   **What goes wrong —** Every `v*` tag takes the same release path. There is no prerelease flag on release creation and no candidate exclusion on the stable tap update. The 0.6.0 updater accepts a suffixed tag and strips the suffix when comparing versions. The first owner-machine candidate is too late to discover this.  
   **Evidence —** Read it at `.github/workflows/release.yml:13`, `:91`, and `:93`, and `libexec/fastsecrets/fastsecrets-update:56` and `:75`. This finding concerns the checked-in workflow and updater. It does not depend on predicting which release the live service will select.  
   **Confidence —** High.  
   **Fix —** Split candidate and stable publication before W8. Explicitly mark candidates as prereleases, exclude them from the stable tap and latest channel, and test the channel decision with candidate tags before publishing one.

7. **Severity — serious. D3 establishes a wire-format rule weaker than the advertised guarantee.**  
   **Where —** D3, D4, D14, T2, T3, `docs/pqc/plan-v3.md:425`.  
   **What goes wrong —** A `-grease` suffix identifies a name convention. It cannot establish what an arbitrary producer put in the opaque body. An ordinary classic stanza with its original tag must be refused, but accepting opaque filler cannot prove that nobody else has another way to recover the file key. “Ignore by every check and count” also leaves a grease-only header unspecified. Counting 41 recipients does not bound the encoded bytes of chip stanzas, duplicates, and filler.  
   **Evidence —** Read it at `libexec/fastsecrets/_fastsecrets-lib:409` for the raw-line counter, `libexec/fastsecrets/fastsecrets-edit:162` for its use in the removal guard, and `src/decrypt.rs:29` for the actual byte limit. The prior local measurement records variable writer overhead at `docs/pqc/review-council.md:54` and `:65`.  
   **Confidence —** High.  
   **Fix —** Require at least one supported PQ stanza, exact tags, complete bounded parsing, and a clearly defined filler exception. Count **all bytes** toward the cap. Parse every noncomment recipient line into an allowed key type, reject duplicate recipients, and encrypt from that parsed list. Check the actual generated header before replacement. Test armor, malformed and filler-only headers, duplicate stanzas, mixed file/chip recipients, and both sides of the byte limit. Claim what the trusted writer emits and what the reader validates.

8. **Severity — serious. The hidden crypto commands need an explicit plaintext and recovery contract.**  
   **Where —** `docs/pqc/plan-v3.md:300`, W1, W3, section 9.  
   **What goes wrong —** A callable raw decrypt command can expose a whole scope outside the normal agent checks. A generic passphrase command also contradicts “cannot write or read anything else.” Mechanically replacing the listed calls misses key self-test streams, terminal prompts alongside piped input, and the requirement to withhold plaintext on a late authentication failure.  
   **Evidence —** Read it at `libexec/fastsecrets/fastsecrets-key:93`, `libexec/fastsecrets/fastsecrets-recovery:68`, `:74`, and `:129`, `src/decrypt.rs:136`, and `libexec/fastsecrets/fastsecrets-edit:332`. The edit path verifies the whole round trip and renames within the destination filesystem. The current agent checks are in callers such as `libexec/fastsecrets/fastsecrets-edit:96`.  
   **Confidence —** High.  
   **Fix —** Define the caller, permitted input, output, and exit status for each operation. Keep recovery locking specific to exactly one parsed PQ identity. Have recovery testing report results without returning the unlocked identity. Preserve terminal-only prompting, full authentication before releasing output, exclusive file creation, and atomic replacement. Test cancellation, truncated final chunks, broken pipes, failed writes, and direct invocation. State the PQ guarantee for **store ciphertext**, with the recovery envelope described separately.

9. **Severity — serious. A generated passphrase shown once is a lockout risk, and the typed alternative has no defensible strength floor.**  
   **Where —** `docs/pqc/plan-v3.md:165`, `:215`, `:219`, D15, T6.  
   **What goes wrong —** Losing the displayed string or saving it incorrectly defeats recovery even with a good file. A predictable 20-character string passes the proposed minimum. A key file placed outside the store can still land in another checkout or a synced folder. T6 can pass by unlocking into an intermediate file without exercising the documented one-command recovery procedure.  
   **Evidence —** Read it at `libexec/fastsecrets/fastsecrets-recovery:97` and `:133`. Today the person must unlock the saved file before enrollment. Read it at `tests/bash/test-recovery.sh:35` for the existing test that writes an unlocked identity to disk.  
   **Confidence —** High.  
   **Fix —** Specify uniform generation from a 32-symbol alphabet, display only on the controlling terminal, and require re-entry from the saved copy before enrollment. Publish the locked file with exclusive creation at a checked destination. Drop the “strongest link” claim for user-chosen phrases. Run the exact documented stock command on env and login files, using the final offline copy, and measure factor 18 on the smallest supported recovery machine.

10. **Severity — serious. D7 can disable nested agent protections and expose unrelated inherited values.**  
    **Where —** D6–D8, T7, T8.  
    **What goes wrong —** If `FASTSECRETS_AGENT` is the only signal and `run` strips every `FASTSECRETS_*` variable, a nested invocation loses agent mode. Conversely, inherited `SECRETS_*` variables need not contain only paths, and masking covers requested values. The login-spec bash path has a separate environment implementation. Reusing the old state directory also mixes old `loaded`, `expires`, `run-only`, sync, and audit records with the new keychain namespace.  
    **Evidence —** Read it at `src/runcmd.rs:261`, `src/audit.rs:35`, `libexec/fastsecrets/fastsecrets-run:158`, `libexec/fastsecrets/fastsecrets-load:274` and `:290`, and `libexec/fastsecrets/_fastsecrets-lib:35`. The index binds **key bytes**, not the key pathname, at `src/index.rs:8`. The edit lock is store-relative at `libexec/fastsecrets/_fastsecrets-lib:361`.  
    **Confidence —** High.  
    **Fix —** Preserve the effective agent signal in children, scrub private settings consistently on both run paths, and use fresh versioned state. Test the actual child environment, nested calls, `--keep-env`, login specs, and a populated 0.x state directory. Test prefixing on keychain reads, writes, expiry deletion, and pruning.

11. **Severity — serious. The Mac spike can pass on an M5 and still ship a broken reader or writer elsewhere.**  
    **Where —** C1, `docs/pqc/plan-v3.md:197`, `:282`, T5, T17.  
    **What goes wrong —** A one-chip round trip and two successful builds do not establish launch on the oldest supported Mac, unattended use, or Linux writes to a mixed chip/file scope. A genuine chip identity may have unsupported access control, a damaged handle, or public metadata inconsistent with the hardware. A qualifying spike also needs evidence for the hybrid combiner, not just successful calls to its two component operations. Section 9 describes only the X25519 hybrid even if the P-256 hybrid ships.  
    **Evidence —** Read it at `src/keyfile.rs:37` and `:122`, `src/p256tag.rs:257` and `:294`, and `libexec/fastsecrets/fastsecrets-key:72` for existing identity, work-limit, public-key, and unattended-use checks. Read it at `.github/workflows/release.yml:49` for deployment target 14 and `:53` for the skipped Intel smoke test. The plan itself requires age 1.4.0 plus a plugin for its chip interoperability test at `docs/pqc/plan-v3.md:199`.  
    **Confidence —** High.  
    **Fix —** Add independent hybrid vectors or a reviewed reference comparison, both identity halves and access-control validation, cross-platform mixed-recipient writes, and tests on unsupported hardware, an older OS, SSH, and scheduled execution. Measure cold launch with the packaged Swift bridge. Keep spike keys out of real stores. **A** leaves file-key theft exposure at launch. **B** makes hardware coverage and latency release blockers. **C** needs a fail-closed opt-in and a way to defer the feature without stranding any enrolled key.

12. **Severity — serious. T12 and T16 cannot establish the proposed crypto assurance.**  
    **Where —** D2, `docs/pqc/plan-v3.md:121`, T4, T12, T16.  
    **What goes wrong —** Two refused inputs and a feature listing do not prove absence of every classic code path. The hybrid itself needs curve operations. Interoperability vectors can detect wrong answers but do not establish side-channel resistance or substitute for an implementation audit. The recorded earlier feature build used `legacy-decrypt`; it did not establish the exact v3 configuration for all release targets.  
    **Evidence —** Read it at `Cargo.toml:18`, `Cargo.lock:16`, `Cargo.lock:540`, and `Cargo.lock:741` for the checked-in dependency graph. Read it at `docs/pqc/plan-v2.md:63` for the earlier feature experiment and `src/armor.rs:1` for why generic armor handling can change accepted inputs. The audit warning is reported at `docs/pqc/plan-v3.md:119`.  
    **Confidence —** High.  
    **Fix —** Make the first build gate exercise the exact release feature graph with both legacy features absent, the chosen armor reader, PQ key generation and public derivation, recipient-label compatibility, and the recovery envelope. Keep independent positive and negative vectors. Before launch, review the pinned decapsulation and integration paths, including randomness and side-channel assumptions, and record the unaudited dependency as an explicit residual risk. Scope the public claim to supported algorithms and operations.

13. **Severity — serious. The file-key risk table overstates what a screen lock and a backup exclusion accomplish.**  
    **Where —** `docs/pqc/plan-v3.md:76`, `:87`, `:280`.  
    **What goes wrong —** The table calls both a powered-off and a locked Mac “safe,” while the design permits unattended processes running as the user to decrypt. Excluding the only software identity from backup before proving recovery can turn machine loss into permanent data loss. A chip key also leaves plaintext available through the optional keychain cache.  
    **Evidence —** Read it at `README.md:449` and `:462` for the documented cache and same-user threat model, and `libexec/fastsecrets/fastsecrets-key:72` for the intended unattended behavior.  
    **Confidence —** High.  
    **Fix —** Separate powered-off disk theft from a logged-in, screen-locked session. Tell the user at key creation what a same-user process can copy. Check actual exclusion status, distinguish earlier and third-party backups, and couple the exclusion with a verified recovery copy or an explicit decision to accept key loss. A FileVault status report alone establishes none of those conditions.

14. **Severity — serious. The test plan can pass a slow build and cannot literally pass its own no-`age` requirement.**  
    **Where —** W1–W8, T1, T5, T6, T8, T13.  
    **What goes wrong —** T13 requires only reporting timings, so any slowdown passes. T1 says the whole suite passes without `age`, yet the fixtures, installer test, and interop tests require an independent executable. T8’s existing throwaway-keychain harness also touches the real keychain search list. A normal skipped test is not evidence of isolation.  
    **Evidence —** Read it at `DESIGN.md:249` for existing latency gates, `tests/harness/bench.sh:34` for threshold support, `tests/bash/lib.sh:113` and `tests/install-local.sh:16` for executable dependencies, and `tests/bash/test-keychain.sh:6` for the system-test boundary. The distribution still declares the external dependency at `packaging/homebrew/fastsecrets.rb:33` and advertises it at `install.sh:119`.  
    **Confidence —** High.  
    **Fix —** Land the format refusal, test isolation, and candidate-channel guard before packaging integrated builds. Run product tests with canaries for `age`, `age-keygen`, and the plugin. Give independent interop tests explicit versioned oracle paths. Use an isolated account for system integration. Reinstate numerical latency gates, including warm, cold, and near-cap cases, and test installed artifacts after removing obsolete package dependencies.

15. **Severity — serious. A Windows crypto test leaves the proposed first Windows release without an enrollment path.**  
    **Where —** `docs/pqc/plan-v3.md:347`, `:417`, T14.  
    **What goes wrong —** A new Windows machine needs its own identity and must give its public key to an enrolled writer. The proposed first commands are only `get` and `run`; `key new` still has a bash front end. The crypto unit can pass while the executable cannot start or hand secrets to a child. The proposed lowercase scope grammar also admits Windows device names such as `con`.  
    **Evidence —** Read it at `README.md:370`, `libexec/fastsecrets/fastsecrets-key:25`, `src/main.rs:10`, `src/handoff.rs:10`, and `src/runcmd.rs:675`. Current scope validation accepts uppercase too at `libexec/fastsecrets/fastsecrets-edit:64`.  
    **Confidence —** High.  
    **Fix —** Keep bash writers for 1.0, but make key creation and public-key display portable with the crypto core. Add a Windows executable smoke test that enrolls a disposable machine, performs `get`, and runs a masked child. Define scope filename portability and the Windows disposition of `--fd`, login specs, permissions, and process exit handling.

## Ideas

- **D6 — Drop the foreign setting under the owner’s isolation rule.** Keep the existing independent agent signals and document `FASTSECRETS_AGENT=1` for wrappers. The cost is that wrappers relying solely on `SECRETS_AGENT` must change before upgrading. Read it at `src/audit.rs:35` and `libexec/fastsecrets/_fastsecrets-lib:66`.
- **D7 — Keep default child scrubbing and preserve the effective agent flag.** Let `--keep-env` serve callers deliberately launching the sibling tool with its settings. That costs those callers one explicit flag and preserves nested masking. Read it at `src/runcmd.rs:261`.
- **D8 — Approve the service prefix.** Apply it once in the keychain access functions, including deletes. Leave ambiguous bare-name items alone and tell owners that old cached values may persist until they review them. Read it at `libexec/fastsecrets/_fastsecrets-lib:420`, `:439`, and `:451`.
- **Use a new default store directory for 1.0.** This one path change protects against an old binary that cannot learn a new refusal rule. The cost is updating hard-coded paths and scheduled jobs. It also removes the need to move the only old checkout before the new one has been verified. Read it at `docs/pqc/plan-v3.md:329` and `libexec/fastsecrets/fastsecrets-sync:115`.

## Could not verify

- **Exact upstream feature and interoperability matrix.** The checkout contains the lockfile, local reports, and software-PQ fixtures attributed to Go age 1.3.2 and 1.4.0. It does not establish the 1.3.0 floor, the chip writer’s exact feature requirements, or factor-18 recovery with the documented single command. Settle these with the pinned source and exact release-artifact tests on each claimed minimum version. Read it at `src/kat.rs:93`, `docs/pqc/plan-v2.md:63`, and `tests/bash/test-recovery.sh:35`.
- **The two weeks of PQ news.** The primary papers and advisory are outside the permitted checkout. The plan labels the claim about classical curve weakness as one engineer’s interpretation, then uses it to conclude that ML-KEM carries the guarantee alone. That inference is unsupported by the evidence available here. Remove it from the security rationale unless the primary documents establish it. Read it at `docs/pqc/plan-v3.md:149` and `:156`.
- **Hardware coverage, Swift startup cost, backup behavior, and live release state.** These require supported and unsupported Macs, packaged binaries, an isolated backup test, and inspection of the release channels. In particular, the rollback instructions depend on actual availability of 0.6.0 artifacts. The checkout’s release checklist still contains conflicting public-release statements at `RELEASE-CHECKLIST.md:3`, `:10`, and `:52`. I ran only read-only source inspection inside the checkout. No builds, key generation, system tests, downloads, or live release checks were performed.