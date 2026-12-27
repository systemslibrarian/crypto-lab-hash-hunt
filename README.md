# Hash Hunt

Generic hash attacks · birthday · Floyd · time–memory tradeoffs

## What It Is

A browser laboratory that deliberately shortens SHA-256, then runs real generic attacks on the shortened output. Find collisions, produce meaningfully different colliding letters, transfer a real HMAC tag between them, and compare exhaustive search, full lookup, Hellman chains and rainbow chains. A length-strengthened toy Merkle–Damgård construction then chains real compression collisions into 2^b messages and applies Joux’s attack to H1‖H2. A separate exhibit measures hash-table flooding with chosen inputs and a secret keyed mapping. The last tab is a **Challenge**: you write Gideon Yuval's 1979 two-family swindle yourself, in Python, inside the page, and measure how often it wins. A committee signs only the leading 16 bits of a letter's digest, and your program has to make one tag cover both a dismissal letter and a recommendation letter. This is a teaching demo, not production cryptography, and it does not attack full SHA-256.

Built to the [Crypto Lab master template](https://github.com/systemslibrarian/crypto-lab/blob/main/audits/_MASTER-TEMPLATE.md). The original brief is included. Shared fleet UI and accessibility machinery derives from MIT-licensed work by Paul Clark.

## Exhibits

1. **Birthday room:** fresh hash trials, an exact uniform-output probability model, and explicitly range-limited bounds.
2. **Collision hunt:** a generic collision attack using birthday search or Floyd's two active walk registers; full digests, truncated bits and independent checks.
3. **Meaningful forgery:** two piles or Floyd over an injective letter map. An isolated employer closure signs the dismissal's shortened digest; WebCrypto verifies that tag on the recommendation and rejects a modified tag. Word choices are highlighted; Floyd exposes recorded walk steps.
4. **Chained tables:** actual Hellman/rainbow reductions, endpoint storage, regeneration, false alarms, coverage, online costs and reachable-target hit rates.
5. **Salt experiment:** precompute before drawing fresh salts; distinguish bucket matches, verified preimages, and original passwords.
6. **Multicollisions:** chained compression collisions, 2^b same-digest messages, and an H1‖H2 collision measured against the naive cost.
7. **Hash-table flood:** search distinct names that start in one public bucket, insert them by linear probing, then compare slot visits for the same names under a fresh secret HMAC-SHA-256 mapping. This is a table attack, not a cryptographic digest collision or an implementation of SipHash.
8. **Challenge:** write the meaningful-forgery attack yourself in Python, in the page, and measure it over fresh games.

## Challenge: make one tag cover two letters

The Challenge is the last tab, at `#challenge`. The student writes
`def forge(oracle) -> tuple[bytes, bytes]` and returns the text of a recommendation letter
together with the tag the committee gave for a dismissal letter.

**What the program receives.** A fresh game draws a case reference, which stands in the
first line of every letter of that game, and a fresh non-extractable HMAC-SHA-256 key. The
oracle offers four calls: `info()` for the public facts; `digests(numbers)` for the whole
32-byte SHA-256 digest of each named letter, at most 512 numbers per call and 2,048 letters
per game, and only before the signature; the one counted call `sign(number)`, which signs a
dismissal letter (numbers 0 to 32,767) and returns its 32-byte tag; and `letter(number)` for
one letter as text, at most 8 per game, and only after the signature. Recommendation
letters have the numbers 32,768 to 65,535. A game allows 64 free calls. The letters are
this lab's own letters, and the committee signs only the leading bits of the digest, as in
the Meaningful forgery tab, here always 16 bits.

**Why the order is fixed.** `info()` does not give the case reference, and no letter text
is shown before the signature. Otherwise a program could read the reference, rebuild all
65,536 letters, hash them itself and run a plain second-preimage search: matching one fixed
dismissal letter against all 32,768 recommendation letters wins about 39% of games
(1 − e^(−1/2)) without the birthday idea. With the order fixed, the only way to learn a
digest before choosing the letter to be signed is `digests(numbers)`, within the 2,048-letter
budget, and every letter the program can return is one whose digest it asked for.

**The win rule.** Four conditions, each explained on its own: the committee signed a
dismissal letter; the returned message is a recommendation letter of this case whose digest
the program asked for; the lab's own `verifyMeaningful` accepts the pair, so the two letters
agree on their leading 16 bits while their whole SHA-256 digests differ; and the lab's own
HMAC verifier accepts the tag on the returned letter.

**Predicted results.** With 2^16 = 65,536 short digests, 1,024 wordings of each letter give
1,024 × 1,024 cross pairs and about 16 expected matches, so the worked solution wins
essentially every game (the chance of finding no pair is about e^-16). The starter signs a
dismissal letter and returns that same letter, so it wins none. The control is the solution
with Yuval's shortcut taken out: it compares the whole 32-byte digest instead of the two
bytes the committee signs, finds no pair inside the same budget, and wins none. A program
with no idea at all wins one game in 65,536. A program that hashes one dismissal letter and
2,047 recommendation letters looking for a match to that one wins about 3% of games
(1 − (1 − 2^−16)^2047).

**The kit.** `python/` holds the same game for a student's own computer: `oracle.py`,
`run_game.py`, the starter, the worked solution, fixtures checked against the OpenSSL
command line and RFC 4231, and `python/README.md`. The page serves it as
`hash-hunt-python-kit.zip`.

## When to Use It

Teach generic attack costs and the limits of composition. This attacks tiny output spaces, not full SHA-256 or HMAC. Full SHA-256's approximately 2^128 generic collision scale is a formula only.

## Live Demo

[Hash Hunt](https://systemslibrarian.github.io/crypto-lab-hash-hunt/). Build collision forks, enumerate their messages, flip one fork, and compare a measured H1‖H2 break with the naive 2n-bit birthday cost. Publication follows the complete correctness, browser, accessibility and mutation gate.

## What Can Go Wrong

- A valid tag over a collision-prone digest does not establish which letter was approved.
- Two active Floyd registers exclude seeds, hash state, counters and diagnostics.
- Full lookup covers reachable digests, not all outputs. H(x) targets differ from uniform output targets.
- Hellman's roughly 0.63 model requires the stated parameter relation and heuristic independence. Rainbow's recurrence is a random-function model, not a measured success rate.
- Matching endpoints still require regeneration and verification. Diagnostic coverage/merge sets consume extra temporary memory.
- Salts prevent mapping reuse, not per-user guessing. At 12 bits, accidental valid table answers and multiple preimages are possible.
- Joux multicollisions are not second-preimage attacks. Kelsey–Schneier long-message second-preimage techniques remain out of scope, and no result on this page breaks real SHA-256.
- A public, unkeyed mapping lets an adversary search for colliding table buckets offline. Here the measured cost is the number of table slots inspected during insertion, not SHA-256 collision work. The keyed HMAC comparison is a toy countermeasure illustration, not a benchmark or proof that every server resists denial of service. The selected names, table size and probing algorithm are identical between runs; only the bucket mapping changes. See [Rust's current `HashMap` documentation](https://doc.rust-lang.org/std/collections/struct.HashMap.html) and [Aumasson and Bernstein's SipHash paper (2012)](https://www.aumasson.jp/siphash/siphash.pdf).
- Runtime caps may stop a search. Input changes retire old results; cancellation terminates the worker. Bounded fallback can occupy the main thread if workers cannot be created.

## Real-World Usage

The birthday principle motivates hash lengths. Time–memory tradeoffs explain historical password precomputation, while salts and expensive password hashing address different costs. A shortened hash before a MAC can defeat an otherwise sound MAC construction. Separately, keyed short-input hashing in hash tables makes offline bucket targeting difficult when applications accept attacker-chosen keys; Rust currently documents SipHash 1-3 as its default and explicitly says this default may change.

Primary references: Katz–Lindell third edition §§6.4, 6.6.3 and Appendix A.4; [Boneh–Shoup v0.6 §8.4](https://toc.cryptobook.us/book.pdf); [Joux (CRYPTO 2004)](https://doi.org/10.1007/978-3-540-28628-8_19); [Hellman (1980)](https://www-ee.stanford.edu/~hellman/publications/36.pdf); [Avoine, Junod and Oechslin](https://crypto.junod.info/jacm08.pdf); [Yuval (1979)](https://doi.org/10.1080/0161-117991854025); [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final); [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231.html).

## How to Run Locally

Node 22 or newer:

```sh
npm ci
npm run dev
```

## Build & Verify

```sh
npm test
npm run build
npx playwright install chromium
npm run test:e2e
npm run test:mutations
npm run test:challenge-mutations
```

`npm test` runs the take-home kit's 35 Python cases first, then the browser unit suite.
The kit cases reproduce the OpenSSL digests and tags and the published RFC 4231 HMAC
vector, play the Challenge's win conditions one at a time, enforce every limit and the fixed order of calls, and run
`run_game.py` as a command. 46 executed unit cases cover SHA-256, all truncation widths, RFC 4231's long-key/long-data HMAC example, Floyd predecessors, independently checked collisions, meaningful methods, chain inversion, salt timing, complete and sampled Joux fork enumeration, both H2 cascade modes, exact call accounting, import boundaries, hash-table probes, and the Challenge's own game: its constants, the OpenSSL fixture, the two-pile search winning fresh games while the whole-digest control loses, fresh randomness per game, each win condition on its own, every explanation, the refusals and limits, the case reference kept hidden until the signature, and the post-game record. The flood tests recheck HMAC bucket starts independently with Node's HMAC and count wraparound in linear probing. The exact 163-byte NIST CAVP LongMsg fixture and provenance are in `src/hash/sha256-longmsg-1304.json`. The official ZIP was inaccessible locally; a preserved NIST response file from TclTLS was independently checked with platform SHA-256. No current-ZIP comparison or coverage percentage is claimed.

Twenty-three browser claims use Node SHA-256 to recheck displayed inputs, recovered preimages, every fork transition, sampled multicollision messages, both H2 modes, the final H1‖H2 pair, cost sums and extrapolation. The hash-table claim checks that 24 public collisions cost 300 slot visits and the displayed first eight rows show the expected growing probes. Thirteen more browser tests drive the Challenge panel: its shared layout and placement, the Challenge links and the Challenge tab, the starter and the worked solution over ten fresh games each, the control, misuse and limits, a shared link, and axe at 1280, 380 and 320 pixels. Twenty-four mutations must pass baseline, build, move bundle bytes, fail a named test, restore, and pass again, and 52 more deliberate mistakes in the Challenge game must each make the test named as their owner fail (`npm run test:challenge-mutations`). Accessibility exercises every multicollision state, the hash-table panel and the Challenge panel (arrival, every folded part open, a finished game and a run stopped by an error) at 1280/320 pixels with the unchanged fleet contrast/non-text oracles. Browser QA runs in CI when supported local browser control is unavailable.

Pages, PRs and grouped Dependabot auto-merge use the entire gate; automated merges explicitly dispatch deployment.

## Performance

A measured hash calibration sets a 12–24-bit interaction cap. Searches also enforce time/evaluation limits; letter hashes can be slower. Counts exclude independent verification. Multicollision costs count each H1 compression and H2 evaluation, while naive work above the two-million-call budget is explicitly extrapolated from the measured rate. Chain construction is capped at one million hashes. Timings describe this browser, not production-size SHA-256.

The Crypto Lab catalog integration records this lab’s concept, level, source evidence and fleet automation. Playwright port 4225 is reserved for this lab in the fleet registry; strictPort is enforced and existing servers are never reused.

### Multicollision correction

Choosing a fork to inspect no longer retires the chain; every fork remains flippable.
The table prints choices in stage order, matching the displayed blocks. New searches
retire the previous chain immediately. Independent verification now binds each fork
to its predecessor and each message to its stated mask, and checks complete-set counts.
Mutation replay reads structured test results and rejects crashes or setup failures.

Cancellation in degraded mode is checked before computation starts and on every
progress update or error, so a retired run cannot replace a newer result.

## Deviations from the brief

- **HH-2: retain the hardened mutation runner.** Restoring the base text-search runner would allow a timeout, crash or setup error to masquerade as a kill. The current structured-report validation remains. The repair also clears generated output and captures the baseline bundle hash immediately after an explicit clean build; browser artifact collection had left stale mutant chunks beside the active bundle. A kill still requires the named assertion to fail, a changed successful build, restoration to the original build hash and a passing restored test.
- **HH-12: salted hits are measured, not forced to zero.** A twelve-bit table can accidentally return a valid salted preimage. The visible “TABLE USELESS FOR THIS BATCH” appears only when every table candidate fails verification; the recovery experiment reports the actual count. Under an ideal independent random-function model, a domain of N=4096 with M=2624 stored unsalted outputs has per-user accidental-success probability M(2N−1)/N³. The resulting probability of at least one hit among 20 users is about 0.624%, rather than the audit summary's 0.3%. The extra contribution comes from the table candidate sometimes being the originally sampled password. This is a model calculation, not a guaranteed or measured frequency.
- **Existing accessibility oracles were not weakened.** The audit's condensed files retained the contrast/non-text algorithms. The full reference structure and comments are restored, and missing structural boot assertions now check list semantics, one main landmark, seven tabs, the skip-link destination, default inputs, closed disclosures and absence of theme controls. The lab-specific state driver remains adapted to Hash Hunt.

## Audit repair evidence

HH-1 now has both a genuine same-type eight-bit collision control and a deterministic Floyd run with four actual same-type retries before the cross-type forgery. The page logs the rejected letter pairs, and browser tests hash those letters with Node SHA-256. Separate mutations bypass the semantic verifier and the retry step.

The salt-timing test exercises the real inline fallback and observes the actual CSPRNG calls. Each salt must be drawn after the real table-build completion callback. A mutation creates the targets before construction, and must fail that test; this is distinct from the existing invalid-bucket-answer mutation. Table construction still has no access to salts. The experiment uses the full lookup table as described on the page.

The full lookup is named Bcrypt Forge’s Scenario B; Hash Zoo, DNSSEC Chain, Feistel Forge and Grover have framed links. Non-byte-aligned controls expose the final-byte mask and measured cap. Explicit Hellman/rainbow start-point fixtures confirm that an index is not accepted as a preimage merely because it is a stored start.

Counts are obtained with `npx vitest list --json`, `npm test` (which expands parameter rows to 37), `npx playwright test --list` (23 claims plus two accessibility drives), and the 24-entry `scripts/mutations.json`. No tests are skipped. Local browser runs can select an installed Chromium with `CHROMIUM_PATH`; the registered port, deployment workflow, header and theme pin are unchanged.

Mutation restoration hashes the JavaScript files listed by each fresh Vite build manifest. Unreferenced files left by browser artifact collection are excluded; baseline, mutant and restored builds still have to satisfy every assertion and hash check.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **SHA-256 construction.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash-function standard for SHA-256.
- **HMAC construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The keyed-hash authentication specification for the HMAC component.
- **Parallel collision search.** P. C. van Oorschot, M. J. Wiener. Parallel Collision Search with Cryptanalytic Applications. Journal of Cryptology 12(1), 1999. [doi:10.1007/pl00003816](https://doi.org/10.1007/pl00003816). Runs collision search in parallel for cryptanalytic attacks, the scaling step after the single-machine birthday and Floyd searches of the collision hunt, which the lab names but does not implement.
- **Meaningful-collision attack on signatures.** G. Yuval. How to Swindle Rabin. Cryptologia 3(3), 1979. [doi:10.1080/0161-117991854025](https://doi.org/10.1080/0161-117991854025). Shows a computational short-cut that can compromise Rabin's digital signature system; the lab cites it for the meaningful forgery, where a tag approved on one letter also verifies on its colliding twin.
- **Hellman's time-memory trade-off.** M. E. Hellman. A Cryptanalytic Time-Memory Trade-Off. IEEE Transactions on Information Theory 26(4), 1980. [doi:10.1109/tit.1980.1056220](https://doi.org/10.1109/tit.1980.1056220). Recovers a key of any N-key cryptosystem in about N^(2/3) operations with N^(2/3) words of memory after an N-operation precomputation, between exhaustive search and full table lookup; the chained tables exhibit runs this trade-off as Hellman tables against the shortened hash.
- **Faster time-memory trade-off.** P. Oechslin. Making a Faster Cryptanalytic Time-Memory Trade-Off. Advances in Cryptology - CRYPTO 2003, 2003. [doi:10.1007/978-3-540-45146-4_36](https://doi.org/10.1007/978-3-540-45146-4_36). Proposes a faster cryptanalytic time-memory trade-off; read it beside the chained tables exhibit, which builds Hellman and rainbow chains over the same shortened hash, and the salt experiment, where fresh salts stop a precomputed table from being reused.
- **Multicollisions and cascaded hashes.** A. Joux. Multicollisions in Iterated Hash Functions. Application to Cascaded Constructions. Advances in Cryptology - CRYPTO 2004, 2004. [doi:10.1007/978-3-540-28628-8_19](https://doi.org/10.1007/978-3-540-28628-8_19). Studies multicollisions in iterated hash functions and applies them to cascaded constructions; the multicollision exhibit chains b compression collisions into 2^b same-digest messages and uses them to collide H1‖H2.
- **Keyed hashing for hash tables.** J.-P. Aumasson, D. J. Bernstein. SipHash: A Fast Short-Input PRF. Progress in Cryptology - INDOCRYPT 2012, 2012. [doi:10.1007/978-3-642-34931-7_28](https://doi.org/10.1007/978-3-642-34931-7_28). Defines SipHash, a fast pseudorandom function for short inputs; the hash-table flood cites it for keyed bucket mappings, while the flood's keyed comparison itself uses HMAC-SHA-256.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Collision Vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/)
- [Babel Hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)
- [DNSSEC Chain](https://systemslibrarian.github.io/crypto-lab-dnssec-chain/)
- [Feistel Forge](https://systemslibrarian.github.io/crypto-lab-feistel-forge/)
- [Grover](https://systemslibrarian.github.io/crypto-lab-grover/)

<!-- END GENERATED RELATED DEMOS -->

Also connected: [Bcrypt Forge](https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/), [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/), [Factor Forge](https://systemslibrarian.github.io/crypto-lab-factor-forge/), [Log Forge](https://systemslibrarian.github.io/crypto-lab-log-forge/).

Source review used the sibling commits pinned in the brief. Bcrypt Forge has a full dictionary map described as rainbow precomputation; this lab adds actual column-dependent rainbow chains. Cryptanalytic collisions and length extension remain separate demos.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
