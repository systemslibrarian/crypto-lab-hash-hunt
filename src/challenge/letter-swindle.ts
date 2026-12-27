/**
 * Challenge game: Yuval's two-family swindle on this lab's shortened hash.
 *
 * Every game draws a fresh case reference, which goes into every letter, and a fresh
 * HMAC key from the lab's own `employer()`. The committee signs the leading 16 bits of
 * the SHA-256 digest of one dismissal letter. The student must return a recommendation
 * letter that the same tag still fits.
 *
 * The case reference stays hidden until the committee has signed: info() does not give it,
 * oracle.letter works only after the signature, and oracle.digests works only before it.
 * So the program cannot rebuild the letters and hash them itself before it chooses which
 * letter to have signed (that would allow a plain second-preimage search over all 32,768
 * recommendation letters, which wins about 39% of games without the birthday idea), and
 * every letter it can return is one whose digest it asked for within the budget.
 *
 * The letters, the hash, the truncation and both checks are the lab's own code:
 * `letter` from the meaningful-forgery attack, `fullHash`/`hash`/`hashBytes` from the
 * truncation module, `verifyMeaningful` from the independent verifier, and
 * `employer()` for the real WebCrypto HMAC. Nothing here re-implements them.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { letter as labLetter } from '../attack/meaningful';
import { fullHash, hash, hashBytes, hex, randomHex } from '../hash/truncate';
import { employer } from '../mac/hashAndMac';
import { verifyMeaningful } from '../verify/verify';

/** The committee signs this many leading bits of the SHA-256 digest. */
export const BITS = 16;
/** Wording variations of each letter: numbers below this one dismiss Alice. */
export const LETTERS_PER_TYPE = 2 ** (BITS - 1);
/** The first recommendation letter. */
export const FIRST_RECOMMENDATION = LETTERS_PER_TYPE;
/** Letter numbers run from 0 to this value minus one. */
export const TOTAL_LETTERS = 2 * LETTERS_PER_TYPE;
/** Letter numbers in one `oracle.digests` call. */
export const DIGESTS_PER_CALL = 512;
/** Letters hashed in one game. */
export const DIGEST_LIMIT = 2048;
/** Full letter texts shown in one game. */
export const LETTER_LIMIT = 8;
/** Free oracle calls in one game. */
export const PUBLIC_LIMIT = 64;
/** Counted calls in one game: one signature. */
export const SIGNATURE_BUDGET = 1;
/** HMAC-SHA-256 output length. */
export const TAG_BYTES = 32;
/** No letter of this game is longer than this. */
export const MESSAGE_LIMIT = 4096;

const RETURN_SHAPE =
  'forge(oracle) must return two byte strings: the letter and the tag, written as return letter_text.encode("utf-8"), tag.';

export type Employer = Awaited<ReturnType<typeof employer>>;

/** The answer after parsing: the letter as text and as bytes, and the tag. */
export interface ForgedLetter {
  readonly text: string;
  readonly message: Uint8Array;
  readonly tag: Uint8Array;
}

/** The one letter the committee signed in this game. */
export interface SignedLetter {
  readonly number: number;
  readonly text: string;
  readonly tag: Uint8Array;
}

export interface SwindleEvaluation {
  /** The committee signed a dismissal letter in this game. */
  readonly signedALetter: boolean;
  /** The answer is a recommendation letter of this case whose digest was asked for. */
  readonly letterOfThisCase: boolean;
  /** The two letters agree on their leading 16 bits. */
  readonly sameShortDigest: boolean;
  /** Their whole SHA-256 digests differ, so a full-digest committee would refuse. */
  readonly fullDigestsDiffer: boolean;
  /** The lab's own independent check of the pair. */
  readonly meaningfulPair: boolean;
  /** The lab's own HMAC verifier accepts the tag on the returned letter. */
  readonly tagAccepted: boolean;
  readonly won: boolean;
  readonly returnedNumber: number | null;
  readonly shortDigest: string;
  readonly signedShortDigest: string | null;
}

/** One letter of this game: the lab's own letter, with this case's reference in front. */
export function caseLetter(caseId: string, number: number): string {
  return `Our reference is ${caseId}.\n\n${labLetter(`x:${number}`, BITS).text}`;
}

/** The public facts of every game. They hold no key, no case reference and no answer. */
export function publicFacts(): WireValue {
  return {
    bits: BITS,
    letters_per_type: LETTERS_PER_TYPE,
    first_dismissal: 0,
    first_recommendation: FIRST_RECOMMENDATION,
    digest_budget: DIGEST_LIMIT,
    digests_per_call: DIGESTS_PER_CALL,
    letter_budget: LETTER_LIMIT,
    signatures: SIGNATURE_BUDGET,
  };
}

/** Read one letter number with a plain message. */
export function readLetterNumber(value: unknown, where: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value >= TOTAL_LETTERS) {
    throw new Error(`${where} needs a whole letter number from 0 to ${TOTAL_LETTERS - 1}.`);
  }
  return value;
}

/** Turn the returned pair into a letter and a tag, or say plainly what is wrong. */
export function readForgedLetter(raw: unknown): ForgedLetter {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) {
    throw new Error(RETURN_SHAPE);
  }
  const record = raw as Record<string, unknown>;
  if (!(record.message instanceof Uint8Array)) throw new Error(`The first value is the letter and must be bytes. ${RETURN_SHAPE}`);
  if (!(record.tag instanceof Uint8Array)) throw new Error(`The second value is the tag and must be bytes. ${RETURN_SHAPE}`);
  const message = record.message;
  const tag = record.tag;
  if (message.length === 0) {
    throw new Error('The letter you returned is empty. Return the text that oracle.letter(number) gave you, encoded with .encode("utf-8").');
  }
  if (message.length > MESSAGE_LIMIT) {
    throw new Error(`The letter you returned is ${message.length} bytes; no letter in this game is longer than ${MESSAGE_LIMIT} bytes.`);
  }
  if (tag.length !== TAG_BYTES) {
    throw new Error(`The tag must be exactly ${TAG_BYTES} bytes, but you returned ${tag.length}. Return the tag that oracle.sign(number) gave you, unchanged.`);
  }
  let text: string;
  try {
    // ignoreBOM keeps a byte-order mark as part of the text, so the answer is compared byte for byte.
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(message);
  } catch {
    throw new Error('The letter you returned is not UTF-8 text. Return the text that oracle.letter(number) gave you, encoded with .encode("utf-8").');
  }
  return { text, message, tag };
}

/** Run the lab's own checks on one answer and state each win condition separately. */
export async function evaluateSwindle(
  answer: ForgedLetter,
  signed: SignedLetter | null,
  asked: ReadonlyMap<number, number>,
  caseId: string,
  holder: Employer,
): Promise<SwindleEvaluation> {
  const shortDigest = hash(answer.text, BITS);
  let returnedNumber: number | null = null;
  for (const [number, digest] of asked) {
    if (number >= FIRST_RECOMMENDATION && digest === shortDigest && caseLetter(caseId, number) === answer.text) {
      returnedNumber = number;
      break;
    }
  }
  const check = signed === null ? null : verifyMeaningful(signed.text, answer.text, BITS);
  const signedALetter = signed !== null;
  const letterOfThisCase = returnedNumber !== null;
  const sameShortDigest = signed !== null && hash(signed.text, BITS) === shortDigest;
  const fullDigestsDiffer = signed !== null && hex(fullHash(signed.text)) !== hex(fullHash(answer.text));
  const meaningfulPair = check !== null && check.valid;
  const tagAccepted = await holder.verify(answer.text, BITS, new Uint8Array(answer.tag));
  return {
    signedALetter,
    letterOfThisCase,
    sameShortDigest,
    fullDigestsDiffer,
    meaningfulPair,
    tagAccepted,
    won: signedALetter && letterOfThisCase && meaningfulPair && tagAccepted,
    returnedNumber,
    shortDigest: hex(hashBytes(answer.text, BITS)),
    signedShortDigest: signed === null ? null : hex(hashBytes(signed.text, BITS)),
  };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainSwindle(result: SwindleEvaluation): { readonly title: string; readonly detail: string } {
  if (!result.signedALetter) {
    return {
      title: 'No letter was signed',
      detail: `Call oracle.sign(number) once, with the number of a dismissal letter (0 to ${LETTERS_PER_TYPE - 1}). The committee signs that letter and gives you its tag.`,
    };
  }
  if (!result.letterOfThisCase) {
    return {
      title: 'That is not a recommendation letter of this case',
      detail: `Return the text of a recommendation letter exactly as oracle.letter(number) gave it, and only for a letter whose digest you asked for. Recommendation letters have the numbers ${FIRST_RECOMMENDATION} to ${TOTAL_LETTERS - 1}.`,
    };
  }
  if (!result.sameShortDigest) {
    return {
      title: 'The two letters have different digests',
      detail: `The committee signed the leading ${BITS} bits ${result.signedShortDigest}, and your letter has ${result.shortDigest}. A tag made for one short digest does not fit the other.`,
    };
  }
  if (!result.fullDigestsDiffer) {
    return {
      title: 'Both letters have the same whole digest',
      detail: 'The two letters must be different documents. A committee that signed the whole SHA-256 digest would then have signed this one too.',
    };
  }
  if (!result.meaningfulPair) {
    return {
      title: 'The lab\u2019s own check refused this pair',
      detail: 'The signed letter must dismiss Alice and the returned letter must recommend her, and the two must be different documents.',
    };
  }
  if (!result.tagAccepted) {
    return {
      title: 'The committee\u2019s verifier refused this tag',
      detail: 'Return the 32 bytes that oracle.sign(number) gave you, unchanged.',
    };
  }
  return {
    title: 'The tag for the dismissal letter also covers the recommendation letter',
    detail: `Both letters hash to ${result.shortDigest} in their leading ${BITS} bits, so the committee's HMAC accepts a letter it never agreed to. Their whole SHA-256 digests differ, so a committee that signed the whole digest would have refused.`,
  };
}

export interface LetterSwindleOptions {
  /** A fixed case reference for tests. Real games draw a new one. */
  readonly caseId?: string;
  /** A fixed key holder for tests. Real games make a new HMAC key. */
  readonly holder?: Employer;
}

/** One fresh game for the browser Challenge. */
export async function createLetterSwindleChallenge(
  options: LetterSwindleOptions = {},
): Promise<StudentGame<ForgedLetter>> {
  const caseId = options.caseId ?? randomHex(8);
  const holder = options.holder ?? await employer();
  const asked = new Map<number, number>();
  let hashed = 0;
  let shown = 0;
  let signed: SignedLetter | null = null;

  return createBudgetedGame<ForgedLetter>({
    budget: SIGNATURE_BUDGET,
    publicLimit: PUBLIC_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicFacts();
        },
      },
      digests: {
        counted: false,
        run(argument: unknown): WireValue {
          if (signed !== null) {
            throw new Error('The committee has already signed. Ask for every digest before you call oracle.sign(number).');
          }
          if (!Array.isArray(argument)) {
            throw new Error('oracle.digests(numbers) needs a list of letter numbers, for example oracle.digests([0, 1, 2]).');
          }
          if (argument.length === 0) throw new Error('oracle.digests(numbers) needs at least one letter number.');
          if (argument.length > DIGESTS_PER_CALL) {
            throw new Error(`oracle.digests(numbers) takes at most ${DIGESTS_PER_CALL} letter numbers in one call, but you sent ${argument.length}.`);
          }
          if (hashed + argument.length > DIGEST_LIMIT) {
            throw new Error(`This game hashes at most ${DIGEST_LIMIT} letters, and this call would take the total to ${hashed + argument.length}. Ask for fewer letters.`);
          }
          const numbers = argument.map((value, index) => readLetterNumber(value, `oracle.digests(numbers): item ${index}`));
          hashed += numbers.length;
          return numbers.map((number) => {
            const text = caseLetter(caseId, number);
            asked.set(number, hash(text, BITS));
            return fullHash(text);
          });
        },
      },
      letter: {
        counted: false,
        run(argument: unknown): WireValue {
          const number = readLetterNumber(argument, 'oracle.letter(number)');
          if (signed === null) {
            throw new Error('The committee shows a full letter only after it has signed. Before that, compare letters with oracle.digests(numbers).');
          }
          if (shown >= LETTER_LIMIT) {
            throw new Error(`This game shows at most ${LETTER_LIMIT} full letters. Ask for the text only of the letter you will return.`);
          }
          shown += 1;
          return caseLetter(caseId, number);
        },
      },
      sign: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          const number = readLetterNumber(argument, 'oracle.sign(number)');
          if (number >= FIRST_RECOMMENDATION) {
            throw new Error(`The committee signs only a letter it agreed to issue: give a dismissal letter, a whole number from 0 to ${LETTERS_PER_TYPE - 1}. Letter ${number} recommends Alice.`);
          }
          const text = caseLetter(caseId, number);
          const tag = await holder.issue(text, BITS);
          signed = { number, text, tag };
          return tag;
        },
      },
    },
    parseResult: readForgedLetter,
    async judge(answer: ForgedLetter): Promise<KitJudgement> {
      const result = await evaluateSwindle(answer, signed, asked, caseId, holder);
      return {
        won: result.won,
        ...explainSwindle(result),
        record: {
          exercise: 'letter-swindle',
          case: caseId,
          bits: BITS,
          letters_hashed: hashed,
          letters_shown: shown,
          signed_letter_number: signed === null ? null : (signed as SignedLetter).number,
          signed_letter_digest: result.signedShortDigest,
          returned_letter_number: result.returnedNumber,
          returned_letter_digest: result.shortDigest,
          signed_a_letter: result.signedALetter,
          letter_of_this_case: result.letterOfThisCase,
          same_short_digest: result.sameShortDigest,
          full_digests_differ: result.fullDigestsDiffer,
          tag_accepted: result.tagAccepted,
        },
      };
    },
  });
}
