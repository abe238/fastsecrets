# Owner feedback on plan-v2

Returned by Plannotator on 2026-12-06 for `docs/pqc/plan-v2.md` at commit 9d80d19, saved as
returned. The session gave no decision line and no overall comment: 13 annotations only. The
line numbers are Plannotator's. `plan-v3.md` answers each note.

---

# File Feedback

I've reviewed this file and have 13 pieces of feedback:

## 1. (lines 18–20) Feedback on: "A machine gets a second key file that only fastsecrets uses. The old key file is never changed, so the sibling secrets tool keeps working. The reader loads both keys while any classic scope remains, so there is no key swap and no moment a machine can be locked out.
The downgrade guard is a local pin on each machine. A committed posture file tells new machines what the store is; once a machine has seen PQ, classic is refused there until a person says otherwise on that machine."
> You're thinking too much about this. Anyone who is on a version before 1 will not get PQ. Anyone who installs version 1 or any new install will just automatically be on PQ, and that's it. Like, in fact, anything older than that, just basically tell them you're going to have to call it quits and move forward. Almost nobody is using this application right now, so the moment is now. In fact, if we can just ship it as 1.0 with this and like avoid any migration, avoid everything else, just ignore it, just move forward, then there would be the best thing to do.

## 2. (lines 24–26) Feedback on: "Existing stores migrate scope by scope. Each machine’s new key is approved by the owner against the exact old key it replaces. Nothing has to be pushed by a machine that cannot push."
> Stop spending time on migration, just build it outright from the get-go. Our goal is to launch with Pq for the public. Go!

## 3. (lines 56–73) Feedback on: "	src/se_macos.rs loads existing Secure Enclave keys and has no code to create one"
> Explain this better so MAC SE are just flat out not able to use PQ? 

## 4. (lines 79–88) Feedback on: "Plain. A new Mac key is a PQ identity file, mode 600, in a folder only fastsecrets uses. The sealed option is dropped, for four reasons: the owner chose software keys; the chip code cannot create a key (F10), so sealing would bring back age-plugin-se or need new unsafe code known only from a reviewer’s memory; sealing to a chip key needs the crate’s legacy feature, which would let the native writer produce classic files again (F6); and a sealed key is a plain software key from its first use onward (A-7), while costing the chip’s latency on every read (F15, G-5). Driven by A-7 and G-5, against Astra’s own recommendation A-I1. If hardware binding is wanted later, the candidate is a post-quantum Secure Enclave key (age1tagpq1), which has no classic wrap and cannot be copied; it is a spike after 1.0.0 (section 10, U7)."
> This feels lackluster. This feels like it's hacky. Is this the absolute best way? Is this how we're going to move forward, or should we just create code commits and PRs on these libraries to help them figure out how to just move everything moving forward? I don't understand how big of a risk would it be to not have the keys at rest be sealed.

## 5. (lines 90–98) Feedback on: "A PQ store never runs an age program"
> Is that the case? Or if Age gets upgraded, then we would use that? Like, I don't quite understand where it seems like we're moving away from Age, but that is such a good library. Like, what is the replacement for it? Do you actually do a good research on what would be the best dependencies and tools that we need for this to work and for this to work in Rust and quickly and fast?

## 6. (lines 100–106) Feedback on: "Q3. Is posture the right anchor? Only for discovery; the guard is a local pin. The committed posture file tells a machine what the store claims to be. Each machine records what it has seen in its own state folder, and that record only moves toward PQ. Deleting or editing posture changes nothing on a machine that has pinned (A-3, G-1). A violation is Refused, checked after de-armoring and before any identity or delegation choice (A-5). A machine with no pin never writes classic ciphertext until a person accepts that on that machine, which closes the fresh-clone gap without a server (the call on disagreement 4 in review-council.md)."
> This is extremely hard for me to understand what to make the decision, or what are the trade-offs. Can you explain this better and simpler so I understand? I can easily pick either A or B, or if I go with your recommendation, to understand what am I missing by doing that?

## 7. (lines 108–112) Feedback on: "Q4. Migration: weakest step, and per scope or all at once? Per scope. The weakest steps of v1 were Check and Switch: they needed every machine to push, matched keys by label, and swapped keys in a way that could lock a machine out (A-1, A-2, A-4, G-2, G-7). v2 migrates one scope per commit under a migrating store state, uses a mapping from each exact old key to its new key that the owner approves, and loads both identities so no swap exists (section 4.6)."
> We don't need any migration. Just move forward as if it was fresh, as I said before. For Fast Secrets, we're just going to launch 1.0 as the very first public version with PQ already being part of it. So ignore any migrations, just start fresh with whatever you need to be successful.

## 8. (lines 114–119) Feedback on: "Q5. Is a passphrase-locked recovery key enough for a PQ claim? Yes, with a generated passphrase. Passphrase encryption in age is symmetric (scrypt, then ChaCha20-Poly1305), and age labels it post-quantum (read: age-encryption.org/pq-warning and the crate’s scrypt label). The claim holds only as far as the passphrase has entropy, so recovery init generates one by default: 26 random characters from a 32-symbol alphabet (130 bits), shown once. A typed passphrase stays possible behind a flag with a 20-character minimum. Driven by A-9, G-12."
> Given the recent developments in the past 7 to 10 days about post-quantum cryptography, are you sure this is the best way? If this had to be peer-reviewed, this is the absolute best recommendation for us to move forward, or is there a different one? And if so, what are the trade-offs? You're not giving me enough context for me to be able to make an A-or-B decision easily.

## 9. (lines 123–127) Feedback on: "Q7. Does the hybrid or the header cap bite? The hybrid is kept; the cap is now a rule. The hybrid ML-KEM-768 plus X25519 recipient is what age ships and both reviewers accept it. Two details bite and are handled: a PQ scope holds at most 41 recipients, enforced on write, and an over-cap file is Refused with a message that says so (F3 to F5, A-10, G-6); grease stanzas are ignored by every count and check (F4, G-4)."
> I don't understand this. What are you asking from me? What are the trade-offs?

## 10. (lines 129–131) Feedback on: "Q8. Windows gaps. Native Windows moves from 0.9.0 to 1.1.0 and ships reader first (section 8). The gap is the bash side and the Unix-only code (F16, G-11), far more than key wrapping. 1.0.0 documents WSL2 as a Linux install once the suite has run there."
> We will deal with Windows later. I want you to consider it in our decision making for what we're building, but it will be the fast follow. If we are completely unable and it is completely impossible to port our Linux and Mac implementation of PQ to Windows, then we won't and we will have to wait.

## 11. (lines 135–148) Feedback on: "D1	A new key path, SECRETS_PQ_KEY, default ~/.config/fastsecrets-keys/pq.txt. AGE_KEY is never written, moved or renamed	The sibling tool shares AGE_KEY (F9, A-6). v1’s Adopt step would have broken it on every Mac"
> Stay separate from the secrets CLI. Just use whatever you need to do and use names that are unique to you, so there's absolutely no conflict with that old version.

## 12. (lines 135–148) Feedback on: "D2	The reader uses identities from SECRETS_PQ_KEY and AGE_KEY together until the store is finalized	Removes the swap (A-4, G-7). Not council-reviewed (section 12)
D3	The binary is built with the crate’s legacy-decrypt feature only	The native writer then cannot encrypt to a classic recipient (F6)
D4	New stores are PQ on every platform from 0.7.0; init --classic stays until 2.0.0	Owner decision
D5	From 0.7.0, a write to a classic scope needs a one-time fastsecrets pq accept-classic on that machine	Closes the fresh-clone gap; lands v1’s “classic read-only by default” before the release candidate (G-13)
D6	Migration writes nothing to the store until the owner has approved every key	Removes canary and ack files, the read-only server problem and the tamper surface (A-1, A-2)
D7	The env file and the logins file of a scope switch in one commit, with a pathspec	A-4, A-6, G-3
D8	A machine that is not enrolled blocks its scopes; --retire is explicit	Can never lock out a machine by default
D9	--squash-history is dropped	Both reviewers (A-12, G-9). It erases audit evidence and removes nothing from clones or the provider
D10	set stamps each name with #@set NAME EPOCH; the switch stamps #@migrated EPOCH	pq status can then say which values predate migration (A-12, G-9)
D11	New and migrated stores get a .gitattributes holding * -text	Stops line-ending conversion of recipients/, posture, audit-seals/ and armored files on Windows (G-11)
D12	The binary and the helpers refuse to run together when their versions differ	install.sh is not atomic across files (A-3)"
> I don't quite understand what you need for me on each one of these. I think you have good recommendations. You should just follow what you think is best and explain to me trade-offs if I really need to pick between A, B, or C.

## 13. (line 155) Feedback on: "4.1 Keys and identity sources
SECRETS_PQ_KEY (default ~/.config/fastsecrets-keys/pq.txt; folder mode 700, file mode 600) holds one PQ identity in the standard age identity format (# created:, # public key: age1pq1..., AGE-SECRET-KEY-PQ-1...).
Key creation is native, uses exclusive create, and never overwrites. It refuses a path inside SECRETS_DIR or inside any git work tree.
AGE_KEY keeps its meaning and default. fastsecrets only ever reads it.
Identity sources, in order: SECRETS_PQ_KEY if the file exists, then AGE_KEY if the file exists. At least one must exist.
For a file that must be PQ (section 4.3), only PQ identities are tried.
When the store pin is pq and SECRETS_PQ_KEY exists, AGE_KEY is not opened at all: no Secure Enclave request, no dependence on the sibling tool’s file.
A Secure Enclave handle in AGE_KEY is loaded only when a classic file with a matching stanza is being decrypted.
Delegation to SECRETS_FAST_AGE passes -i for each identity file that exists, and happens only after the posture check has passed.
On a Mac, key creation also excludes the key file from Time Machine and verify reports whether FileVault is on (mechanism unverified, U5). The README states that other backup tools will copy the file.
fastsecrets key shows each key this machine holds and its kind. fastsecrets key new makes a PQ key for a PQ or migrating store and for no store; for a classic store it keeps today’s behavior and passes an explicit key kind (-pq=false, F1) so age 1.4.0 cannot change it."
> As long as this is completely isolated from the secrets CLI implementation and keynames and all the stuff, we should be fine with this. We don't need me for any of this.
