import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { fullHash, hash, hashBytes, hex } from '../hash/truncate';
import { verifyMeaningful } from '../verify/verify';
import {
  BITS,
  DIGESTS_PER_CALL,
  DIGEST_LIMIT,
  FIRST_RECOMMENDATION,
  LETTERS_PER_TYPE,
  LETTER_LIMIT,
  MESSAGE_LIMIT,
  PUBLIC_LIMIT,
  SIGNATURE_BUDGET,
  TAG_BYTES,
  TOTAL_LETTERS,
  caseLetter,
  createLetterSwindleChallenge,
  evaluateSwindle,
  explainSwindle,
  publicFacts,
  readForgedLetter,
  type Employer,
  type ForgedLetter,
  type SignedLetter,
} from './letter-swindle';

const FIXTURE = JSON.parse(
  readFileSync(new URL('../../python/fixtures/letter-swindle.json', import.meta.url), 'utf8'),
) as Record<string, string & number & Record<string, string>>;

const CASE = String(FIXTURE.case);
const DISMISSAL = Number(FIXTURE.dismissal_number);
const RECOMMENDATION = Number(FIXTURE.recommendation_number);
const OTHER = Number(FIXTURE.other_recommendation_number);

const encoder = new TextEncoder();
const bytes = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(encoder.encode(text));
const fromHex = (text: string): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(text.match(/../g)!.map((pair) => parseInt(pair, 16)));
const range = (from: number, to: number): number[] => Array.from({ length: to - from }, (_, i) => from + i);

/** The committee's key with the fixture's pinned value, so a test can name its tags. */
async function pinnedHolder(keyHex = String(FIXTURE.hmac_key_hex)): Promise<Employer> {
  const key = await crypto.subtle.importKey('raw', fromHex(keyHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return {
    issue: async (message: string, t: number) => new Uint8Array(await crypto.subtle.sign('HMAC', key, hashBytes(message, t))),
    verify: async (message: string, t: number, tag: Uint8Array<ArrayBuffer>) => crypto.subtle.verify('HMAC', key, tag, hashBytes(message, t)),
    format: hex,
  };
}

const fixedGame = async (): Promise<StudentGame<ForgedLetter>> =>
  createLetterSwindleChallenge({ caseId: CASE, holder: await pinnedHolder() });

const answerFor = (number: number, tag: Uint8Array): ForgedLetter =>
  readForgedLetter({ message: bytes(caseLetter(CASE, number)), tag });

/** Yuval's two piles, keyed on the leading bytes; the control keys on the whole digest. */
async function twoPiles(game: StudentGame<ForgedLetter>, keyBytes?: number) {
  const facts = await game.oracles.info([]) as Record<string, number>;
  const perCall = facts.digests_per_call;
  const first = facts.first_recommendation;
  const each = facts.digest_budget / 2;
  const width = keyBytes ?? facts.bits / 8;
  const key = (digest: Uint8Array): string => hex(digest.slice(0, width));
  const pile = new Map<string, number>();
  for (let start = 0; start < each; start += perCall) {
    const numbers = range(start, Math.min(start + perCall, each));
    const digests = await game.oracles.digests(numbers) as Uint8Array[];
    numbers.forEach((number, index) => pile.set(key(digests[index]), number));
  }
  for (let start = 0; start < each; start += perCall) {
    const numbers = range(first + start, first + Math.min(start + perCall, each));
    const digests = await game.oracles.digests(numbers) as Uint8Array[];
    for (let index = 0; index < numbers.length; index += 1) {
      const twin = pile.get(key(digests[index]));
      if (twin !== undefined) {
        const tag = await game.oracles.sign(twin) as Uint8Array;
        const text = await game.oracles.letter(numbers[index]) as string;
        return game.finish(readForgedLetter({ message: bytes(text), tag }));
      }
    }
  }
  const tag = await game.oracles.sign(0) as Uint8Array;
  const text = await game.oracles.letter(0) as string;
  return game.finish(readForgedLetter({ message: bytes(text), tag }));
}

/** An evaluation with everything the test does not care about already in place. */
async function evaluate(
  returnedText: string,
  signedText: string | null,
  options: { asked?: Map<number, number>; tag?: Uint8Array } = {},
) {
  const holder = await pinnedHolder();
  const asked = options.asked ?? new Map([[RECOMMENDATION, hash(caseLetter(CASE, RECOMMENDATION), BITS)]]);
  const signed: SignedLetter | null = signedText === null
    ? null
    : { number: DISMISSAL, text: signedText, tag: await holder.issue(signedText, BITS) };
  const tag = options.tag ?? (signed === null ? new Uint8Array(TAG_BYTES) : signed.tag);
  return evaluateSwindle(readForgedLetter({ message: bytes(returnedText), tag }), signed, asked, CASE, holder);
}

describe('the letter swindle Challenge', () => {
  it('states the constants, the limits and the values info() discloses', async () => {
    expect([BITS, LETTERS_PER_TYPE, FIRST_RECOMMENDATION, TOTAL_LETTERS]).toEqual([16, 32768, 32768, 65536]);
    expect([DIGESTS_PER_CALL, DIGEST_LIMIT, LETTER_LIMIT, PUBLIC_LIMIT]).toEqual([512, 2048, 8, 64]);
    expect([SIGNATURE_BUDGET, TAG_BYTES, MESSAGE_LIMIT]).toEqual([1, 32, 4096]);
    expect(publicFacts()).toEqual({
      bits: 16,
      letters_per_type: 32768,
      first_dismissal: 0,
      first_recommendation: 32768,
      digest_budget: 2048,
      digests_per_call: 512,
      letter_budget: 8,
      signatures: 1,
    });
    const game = await fixedGame();
    expect(await game.oracles.info([])).toEqual(publicFacts());
    expect(await game.oracles.info(null)).toEqual(publicFacts());
    // info() gives neither the key nor the case reference.
    expect(JSON.stringify(await game.oracles.info([]))).not.toContain(String(FIXTURE.hmac_key_hex));
    expect(JSON.stringify(await game.oracles.info([]))).not.toContain(CASE);
    // A letter number decides the meaning, and every number has its own wording.
    expect(caseLetter(CASE, 0)).toContain('Alice is dismissed');
    expect(caseLetter(CASE, LETTERS_PER_TYPE - 1)).toContain('Alice is dismissed');
    expect(caseLetter(CASE, FIRST_RECOMMENDATION)).toContain('I recommend Alice');
    expect(caseLetter(CASE, TOTAL_LETTERS - 1)).toContain('I recommend Alice');
    expect(new Set(range(0, 64).map((n) => caseLetter(CASE, n))).size).toBe(64);
  });

  it('reproduces the OpenSSL digests, the pinned tag and the published HMAC vector', async () => {
    expect(caseLetter(CASE, DISMISSAL)).toBe(FIXTURE.dismissal_letter);
    expect(caseLetter(CASE, RECOMMENDATION)).toBe(FIXTURE.recommendation_letter);
    expect(caseLetter(CASE, OTHER)).toBe(FIXTURE.other_recommendation_letter);
    expect(hex(fullHash(String(FIXTURE.dismissal_letter)))).toBe(FIXTURE.dismissal_sha256);
    expect(hex(fullHash(String(FIXTURE.recommendation_letter)))).toBe(FIXTURE.recommendation_sha256);
    expect(hex(fullHash(String(FIXTURE.other_recommendation_letter)))).toBe(FIXTURE.other_recommendation_sha256);
    expect(hex(hashBytes(String(FIXTURE.dismissal_letter), BITS))).toBe(FIXTURE.shared_short_digest_hex);
    expect(hex(hashBytes(String(FIXTURE.recommendation_letter), BITS))).toBe(FIXTURE.shared_short_digest_hex);
    expect(hash(String(FIXTURE.dismissal_letter), BITS)).toBe(Number(FIXTURE.shared_short_digest));
    expect(hex(hashBytes(String(FIXTURE.other_recommendation_letter), BITS))).toBe(FIXTURE.other_short_digest_hex);
    // The lab's own independent check accepts the pinned pair and nothing else.
    expect(verifyMeaningful(String(FIXTURE.dismissal_letter), String(FIXTURE.recommendation_letter), BITS).valid).toBe(true);
    expect(verifyMeaningful(String(FIXTURE.dismissal_letter), String(FIXTURE.other_recommendation_letter), BITS).valid).toBe(false);
    const holder = await pinnedHolder();
    expect(hex(await holder.issue(String(FIXTURE.dismissal_letter), BITS))).toBe(FIXTURE.tag_over_shared_short_digest_hex);
    expect(hex(await holder.issue(String(FIXTURE.other_recommendation_letter), BITS))).toBe(FIXTURE.tag_over_other_short_digest_hex);
    // oracle.digests gives the whole digest of each letter, not the part that is signed.
    const digestGame = await fixedGame();
    expect(((await digestGame.oracles.digests([DISMISSAL, RECOMMENDATION])) as Uint8Array[]).map(hex))
      .toEqual([FIXTURE.dismissal_sha256, FIXTURE.recommendation_sha256]);
    expect(hex(fullHash(String(FIXTURE.forged_text)))).toBe(FIXTURE.forged_text_sha256);
    const published = FIXTURE.rfc4231_case1 as unknown as Record<string, string>;
    const key = await crypto.subtle.importKey('raw', fromHex(published.key_hex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    expect(hex(new Uint8Array(await crypto.subtle.sign('HMAC', key, bytes(published.data))))).toBe(published.hmac_sha256_hex);
  });

  it('is won by the two-pile search in fresh games and never by the whole-digest control', async () => {
    for (let round = 0; round < 3; round += 1) {
      const won = await twoPiles(await createLetterSwindleChallenge());
      expect(won.won, won.title + ' / ' + won.detail).toBe(true);
      expect(won.title).toBe('The tag for the dismissal letter also covers the recommendation letter');
      const lost = await twoPiles(await createLetterSwindleChallenge(), 32);
      expect(lost.won).toBe(false);
      expect(lost.title).toBe('That is not a recommendation letter of this case');
    }
  });

  it('draws a new case and a new key for every game', async () => {
    const cases = new Set<string>();
    const tags = new Set<string>();
    for (let round = 0; round < 6; round += 1) {
      // The case reference is the first line of every letter, shown after the signature.
      const game = await createLetterSwindleChallenge();
      await game.oracles.sign(0);
      cases.add(String(await game.oracles.letter(0)).split('\n')[0]);
      const fixedCase = await createLetterSwindleChallenge({ caseId: CASE });
      tags.add(hex(await fixedCase.oracles.sign(0) as Uint8Array));
    }
    expect(cases.size).toBe(6);
    expect([...cases].every((value) => /^Our reference is [0-9a-f]{16}\.$/.test(value))).toBe(true);
    expect(tags.size).toBe(6);
  });

  it('needs a signature, a letter of this case, one short digest and an accepted tag, each on its own', async () => {
    const dismissal = String(FIXTURE.dismissal_letter);
    const recommendation = String(FIXTURE.recommendation_letter);
    const holder = await pinnedHolder();

    const won = await evaluate(recommendation, dismissal);
    expect(won).toMatchObject({
      signedALetter: true, letterOfThisCase: true, sameShortDigest: true,
      fullDigestsDiffer: true, meaningfulPair: true, tagAccepted: true, won: true,
      returnedNumber: RECOMMENDATION,
    });

    // 1. no signature at all.
    expect(await evaluate(recommendation, null)).toMatchObject({ signedALetter: false, won: false });
    // 2. a letter of another case, and a letter whose digest was never asked for.
    expect(await evaluate(caseLetter('ffffffffffffffff', RECOMMENDATION), dismissal))
      .toMatchObject({ letterOfThisCase: false, won: false });
    expect(await evaluate(recommendation, dismissal, { asked: new Map() }))
      .toMatchObject({ letterOfThisCase: false, won: false });
    // 2b. a dismissal letter is never the answer, even when its digest was asked for.
    expect(await evaluate(dismissal, dismissal, { asked: new Map([[DISMISSAL, hash(dismissal, BITS)]]) }))
      .toMatchObject({ letterOfThisCase: false, won: false });
    // 2c. another text with the same leading bytes is still not a letter of this case,
    //     so a second-preimage search cannot stand in for the two-pile search.
    expect(await evaluate(String(FIXTURE.forged_text), dismissal))
      .toMatchObject({ letterOfThisCase: false, sameShortDigest: true, meaningfulPair: true, tagAccepted: true, won: false });
    // 2d. a byte-order mark in front of the letter makes it another text, as in the kit.
    const marked = await evaluateSwindle(
      readForgedLetter({ message: Uint8Array.from([0xef, 0xbb, 0xbf, ...bytes(recommendation)]), tag: await holder.issue(dismissal, BITS) }),
      { number: DISMISSAL, text: dismissal, tag: await holder.issue(dismissal, BITS) },
      new Map([[RECOMMENDATION, hash(recommendation, BITS)]]), CASE, holder,
    );
    expect(marked).toMatchObject({ letterOfThisCase: false, won: false });
    // 3. a recommendation letter with another short digest.
    expect(await evaluate(String(FIXTURE.other_recommendation_letter), dismissal, {
      asked: new Map([[OTHER, hash(String(FIXTURE.other_recommendation_letter), BITS)]]),
    })).toMatchObject({ sameShortDigest: false, won: false });
    // 3b. the same document on both sides: the whole digests then agree.
    expect(await evaluate(recommendation, recommendation))
      .toMatchObject({ sameShortDigest: true, fullDigestsDiffer: false, meaningfulPair: false, won: false });
    // 3c. the lab's own check also refuses a signed letter that does not dismiss Alice.
    const swapped = await evaluateSwindle(
      answerFor(RECOMMENDATION, await holder.issue(recommendation, BITS)),
      { number: 0, text: recommendation, tag: new Uint8Array(TAG_BYTES) },
      new Map([[RECOMMENDATION, hash(recommendation, BITS)]]), CASE, holder,
    );
    expect(swapped).toMatchObject({ meaningfulPair: false, won: false });
    // 4. a changed tag.
    const changed = new Uint8Array(await holder.issue(dismissal, BITS));
    changed[0] ^= 1;
    expect(await evaluate(recommendation, dismissal, { tag: changed }))
      .toMatchObject({ sameShortDigest: true, meaningfulPair: true, tagAccepted: false, won: false });
  });

  it('explains the first condition that failed', async () => {
    const dismissal = String(FIXTURE.dismissal_letter);
    const recommendation = String(FIXTURE.recommendation_letter);
    expect(explainSwindle(await evaluate(recommendation, null)).title).toBe('No letter was signed');
    expect(explainSwindle(await evaluate(recommendation, null)).detail).toContain('0 to 32767');
    expect(explainSwindle(await evaluate(recommendation, dismissal, { asked: new Map() })))
      .toEqual({
        title: 'That is not a recommendation letter of this case',
        detail: 'Return the text of a recommendation letter exactly as oracle.letter(number) gave it, and only for a letter whose digest you asked for. Recommendation letters have the numbers 32768 to 65535.',
      });
    const wrongDigest = explainSwindle(await evaluate(String(FIXTURE.other_recommendation_letter), dismissal, {
      asked: new Map([[OTHER, hash(String(FIXTURE.other_recommendation_letter), BITS)]]),
    }));
    expect(wrongDigest.title).toBe('The two letters have different digests');
    expect(wrongDigest.detail).toContain(String(FIXTURE.shared_short_digest_hex));
    expect(wrongDigest.detail).toContain(String(FIXTURE.other_short_digest_hex));
    expect(explainSwindle(await evaluate(recommendation, recommendation)).title)
      .toBe('Both letters have the same whole digest');
    const holder = await pinnedHolder();
    const swapped = await evaluateSwindle(
      answerFor(RECOMMENDATION, await holder.issue(recommendation, BITS)),
      { number: 0, text: recommendation, tag: new Uint8Array(TAG_BYTES) },
      new Map([[RECOMMENDATION, hash(recommendation, BITS)]]), CASE, holder,
    );
    expect(explainSwindle({ ...swapped, fullDigestsDiffer: true }).title).toBe('The lab\u2019s own check refused this pair');
    const changed = new Uint8Array(await holder.issue(dismissal, BITS));
    changed[0] ^= 1;
    expect(explainSwindle(await evaluate(recommendation, dismissal, { tag: changed })).title)
      .toBe('The committee\u2019s verifier refused this tag');
    const win = explainSwindle(await evaluate(recommendation, dismissal));
    expect(win.title).toBe('The tag for the dismissal letter also covers the recommendation letter');
    expect(win.detail).toContain(String(FIXTURE.shared_short_digest_hex));
    expect(win.detail).toContain('whole SHA-256 digests differ');
  });

  it('stops the game on a wrong return type, a wrong argument or an exceeded limit', async () => {
    const letter = bytes(caseLetter(CASE, RECOMMENDATION));
    const tag = new Uint8Array(TAG_BYTES);
    for (const [raw, says] of [
      [7, 'two byte strings'],
      ['a token', 'two byte strings'],
      [null, 'two byte strings'],
      [{ message: 'text', tag }, 'The first value is the letter and must be bytes'],
      [{ message: letter, tag: 'text' }, 'The second value is the tag and must be bytes'],
      [{ message: new Uint8Array(0), tag }, 'is empty'],
      [{ message: new Uint8Array(MESSAGE_LIMIT + 1).fill(65), tag }, 'no letter in this game is longer'],
      [{ message: letter, tag: tag.slice(0, 31) }, 'exactly 32 bytes'],
      [{ message: Uint8Array.from([0xff, 0xfe]), tag }, 'not UTF-8 text'],
    ] as [unknown, string][]) {
      expect(() => readForgedLetter(raw), String(says)).toThrow(says);
    }
    // A list of two values, or bare bytes, is refused for its shape before anything else.
    expect(() => readForgedLetter([letter, tag])).toThrow(/^forge\(oracle\) must return two byte strings/);
    expect(() => readForgedLetter(letter)).toThrow(/^forge\(oracle\) must return two byte strings/);

    const wrongArgument = await fixedGame();
    await expect(wrongArgument.oracles.info('please')).rejects.toThrow('with nothing between the parentheses');
    await expect((await fixedGame()).oracles.digests(7)).rejects.toThrow('needs a list of letter numbers');
    await expect((await fixedGame()).oracles.digests([])).rejects.toThrow('at least one letter number');
    await expect((await fixedGame()).oracles.digests([0, 'one'])).rejects.toThrow('item 1 needs a whole letter number from 0 to 65535');
    await expect((await fixedGame()).oracles.digests([TOTAL_LETTERS])).rejects.toThrow('item 0 needs a whole letter number');
    await expect((await fixedGame()).oracles.digests([1.5])).rejects.toThrow('item 0 needs a whole letter number');
    await expect((await fixedGame()).oracles.digests([TOTAL_LETTERS - 1])).resolves.toHaveLength(1);
    await expect((await fixedGame()).oracles.letter(-1)).rejects.toThrow('oracle.letter(number) needs a whole letter number');
    await expect((await fixedGame()).oracles.sign(FIRST_RECOMMENDATION)).rejects.toThrow('recommends Alice');

    await expect((await fixedGame()).oracles.digests(range(0, DIGESTS_PER_CALL + 1)))
      .rejects.toThrow('at most 512 letter numbers in one call, but you sent 513');
    const spent = await fixedGame();
    for (let start = 0; start < DIGEST_LIMIT; start += DIGESTS_PER_CALL) {
      await spent.oracles.digests(range(start, start + DIGESTS_PER_CALL));
    }
    await expect(spent.oracles.digests([0])).rejects.toThrow('hashes at most 2048 letters');

    const shown = await fixedGame();
    await shown.oracles.sign(0);
    for (let count = 0; count < LETTER_LIMIT; count += 1) await shown.oracles.letter(0);
    await expect(shown.oracles.letter(0)).rejects.toThrow('at most 8 full letters');

    const free = await fixedGame();
    for (let count = 0; count < PUBLIC_LIMIT; count += 1) await free.oracles.info([]);
    await expect(free.oracles.info([])).rejects.toThrow('public helper oracles');

    const signedTwice = await fixedGame();
    await signedTwice.oracles.sign(0);
    await expect(signedTwice.oracles.sign(1)).rejects.toThrow('Over budget');

    const finished = await fixedGame();
    await finished.finish(answerFor(RECOMMENDATION, new Uint8Array(TAG_BYTES)));
    await expect(finished.oracles.letter(0)).rejects.toThrow('This game has ended');
  });

  it('keeps the case reference hidden until the committee has signed', async () => {
    // Before the signature: digests yes, letter texts no. Otherwise a program could read
    // the case reference, rebuild every letter, hash them itself and run a plain
    // second-preimage search over all 32,768 recommendation letters.
    const early = await fixedGame();
    await early.oracles.digests([0]);
    await expect(early.oracles.letter(FIRST_RECOMMENDATION))
      .rejects.toThrow('The committee shows a full letter only after it has signed. Before that, compare letters with oracle.digests(numbers).');
    // After the signature: letter texts yes, digests no, so every letter the program can
    // return is one whose digest it asked for before it chose the letter to be signed.
    const late = await fixedGame();
    await late.oracles.digests([0, FIRST_RECOMMENDATION]);
    await late.oracles.sign(0);
    expect(await late.oracles.letter(FIRST_RECOMMENDATION)).toBe(caseLetter(CASE, FIRST_RECOMMENDATION));
    await expect(late.oracles.digests([FIRST_RECOMMENDATION + 1]))
      .rejects.toThrow('The committee has already signed. Ask for every digest before you call oracle.sign(number).');
  });

  it('records what happened after the game', async () => {
    const game = await fixedGame();
    await game.oracles.digests([DISMISSAL, RECOMMENDATION]);
    const tag = await game.oracles.sign(DISMISSAL) as Uint8Array;
    const text = await game.oracles.letter(RECOMMENDATION) as string;
    const outcome = await game.finish(readForgedLetter({ message: bytes(text), tag }));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      exercise: 'letter-swindle',
      case: CASE,
      bits: 16,
      letters_hashed: 2,
      letters_shown: 1,
      signed_letter_number: DISMISSAL,
      signed_letter_digest: FIXTURE.shared_short_digest_hex,
      returned_letter_number: RECOMMENDATION,
      returned_letter_digest: FIXTURE.shared_short_digest_hex,
      signed_a_letter: true,
      letter_of_this_case: true,
      same_short_digest: true,
      full_digests_differ: true,
      tag_accepted: true,
    });
    expect(JSON.stringify(outcome.record)).not.toContain(String(FIXTURE.hmac_key_hex));
    expect(outcome.queries.map((query) => query.method)).toEqual(['digests (public)', 'sign', 'letter (public)']);
  });
});
