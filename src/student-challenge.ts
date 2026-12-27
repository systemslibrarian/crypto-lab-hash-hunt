import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import swindleSolution from '../python/solutions/letter_swindle.py?raw';
import swindleStarter from '../python/starters/letter_swindle.py?raw';
import {
  BITS,
  DIGESTS_PER_CALL,
  DIGEST_LIMIT,
  FIRST_RECOMMENDATION,
  LETTERS_PER_TYPE,
  LETTER_LIMIT,
  PUBLIC_LIMIT,
  TOTAL_LETTERS,
  createLetterSwindleChallenge,
  type ForgedLetter,
} from './challenge/letter-swindle';

/** A number in the panel's sentences, with thousands separators as in the kit's README. */
const n = (value: number): string => value.toLocaleString('en-US');

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const API_HINT =
  'def forge(oracle) -> tuple[bytes, bytes]. oracle.info() returns the public facts. '
  + 'oracle.digests(numbers) returns the whole 32-byte SHA-256 digest of each letter in the list, and works only before the signature. '
  + 'oracle.sign(number) returns the committee\u2019s 32-byte tag for one dismissal letter. '
  + 'oracle.letter(number) returns one letter as text, and works only after the signature. '
  + 'Return the letter and the tag: return letter_text.encode("utf-8"), tag.';

export const letterSwindle: StudentExercise<ForgedLetter> = {
  id: 'hash-letter-swindle',
  label: 'Make one tag cover two letters (Yuval\u2019s swindle)',
  description:
    'A committee signs only the first two bytes of a letter\u2019s digest. Two bytes are short enough that two different letters can share them.',
  inputHint:
    'Return two values: the text of a recommendation letter, encoded with .encode("utf-8"), and the 32 bytes that oracle.sign(number) gave you.',
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the committee signed a dismissal letter, you return a recommendation letter of the same case, the two letters agree on their leading '
      + BITS
      + ' bits while their whole SHA-256 digests differ, and the committee\u2019s own verifier accepts the tag on the letter you return. The result is about this lab\u2019s shortened hash. It says nothing about full SHA-256 or about HMAC.',
  },
  card: {
    construction:
      'A committee has decided to dismiss Alice. It is willing to sign a dismissal letter, and it would never sign a recommendation letter. Each letter has many wordings that mean the same thing, and every wording has a number: '
      + `0 to ${n(LETTERS_PER_TYPE - 1)} dismiss Alice, ${n(FIRST_RECOMMENDATION)} to ${n(TOTAL_LETTERS - 1)} recommend her. `
      + 'Every game draws a new case reference and a new HMAC-SHA-256 key that you never see. The case reference stands in the first line of every letter of that game, and you see it only in the letter texts that the committee shows after it has signed. So you cannot compute a digest yourself before the signature: you ask oracle.digests. '
      + `The committee signs only the leading ${BITS} bits (the first two bytes) of the SHA-256 digest of the letter, not the whole digest. This Challenge calls those two bytes the short digest.`,
    game:
      'Have the committee sign one dismissal letter, then return a recommendation letter that the same tag still fits. You win when the two letters agree on their leading '
      + BITS
      + ' bits, their whole digests differ, and the committee\u2019s verifier accepts the tag on the letter you return.',
    budget:
      `oracle.info(), oracle.digests(numbers) and oracle.letter(number) are free, up to ${PUBLIC_LIMIT} calls in one game. `
      + `One call to oracle.digests takes at most ${DIGESTS_PER_CALL} letter numbers, and a game hashes at most ${n(DIGEST_LIMIT)} letters in all. `
      + `oracle.sign(number) is the counted call: one signature per game, on a dismissal letter only. Ask for every digest before the signature. Full letters come only after it, at most ${LETTER_LIMIT} in one game.`,
    predict:
      `Before you run anything: there are 2^${BITS} = ${n(2 ** BITS)} different short digests. How many wordings of each letter do you expect to need before one of each kind shares a short digest?`,
    notes: [
      'oracle.digests(numbers) gives you the whole 32-byte digest. The committee signs only its first two bytes.',
      'Return the letter exactly as oracle.letter(number) gave it. One changed character changes the digest.',
      'The order is fixed: first every oracle.digests call, then oracle.sign, then oracle.letter.',
    ],
    links: [
      {
        href: 'https://doi.org/10.1080/0161-117991854025',
        label: 'Yuval, How to Swindle Rabin (1979), Appendix B: the two-contract swindle',
      },
      { href: 'https://doi.org/10.17487/RFC2104', label: 'RFC 2104: HMAC, the keyed tag the committee computes' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: swindleStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: swindleSolution,
    title: 'Two piles of letters, one shared short digest',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      `The program hashes 1,024 wordings of the dismissal letter and keeps each short digest in a dictionary. Then it hashes 1,024 wordings of the recommendation letter and stops at the first one whose short digest is already there. Two groups of 1,024 give 1,024 \u00d7 1,024 pairs, and about 16 of those are expected to agree on ${BITS} bits, so a match is almost certain. Looking for a second letter that matches one fixed letter would take about ${n(2 ** BITS)} tries instead, and the game gives you only ${n(DIGEST_LIMIT)} digests: it hides the case reference until the signature, so you cannot compute digests yourself. `
      + 'The committee then signs its own dismissal letter, and its tag covers the recommendation letter as well, because the HMAC never saw more than those two bytes. The whole SHA-256 digests of the two letters differ, so a committee that signed the whole digest would have refused the second letter. Neither SHA-256 nor HMAC is broken here: the committee threw away all but two bytes before signing.',
  },
  createGame: () => createLetterSwindleChallenge(),
};

export function mountHashHuntChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [letterSwindle],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make one tag that the committee issued for a dismissal letter also fit a recommendation letter.',
    intro:
      'The Meaningful forgery tab runs this attack for you. Now you write it yourself in Python and measure how often it works. The committee signs only the first two bytes of a letter\u2019s SHA-256 digest, so two letters that mean opposite things can share everything the committee ever sees. Gideon Yuval described this in 1979: write many versions of the document the signer accepts, many versions of the one they would refuse, and wait until one of each has the same checksum.',
    rules:
      `Every game draws a new case reference for its letters and a new HMAC key. You win a game when the committee signed a dismissal letter, you return a recommendation letter of the same case whose digest you asked for, the two letters agree on their leading ${BITS} bits while their whole SHA-256 digests differ, and the committee\u2019s verifier accepts the tag on the letter you return. A game hashes at most ${n(DIGEST_LIMIT)} letters, shows at most ${LETTER_LIMIT} full letters, allows ${PUBLIC_LIMIT} free calls and one signature. Digests come only before the signature, and full letters only after it. An exception, a wrong return type or a broken rule stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new case and a new key. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls your program made and what the game returned. The committee\u2019s key is never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Write down how many wordings of each letter you expect to need, and compare it with ${n(2 ** BITS)}, the number of different short digests.`,
        'Run the starter without changing it. It signs a dismissal letter and hands that same letter back. Say in one sentence why that wins nothing.',
        'Write the two-pile search and measure it over ten games.',
        'Change your program so that it hashes only one dismissal letter and spends the rest of the budget on recommendation letters that might match it. Measure it over ten games and explain the difference.',
        'Say what the committee would have to sign instead so that the same attack needs far more work.',
      ],
      handIn: 'Hand in your program, the exported results of both measurements, and your answers to the last two steps.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'hash-hunt-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'hash-hunt-challenge.json',
    onMount: (mounted) => {
      // The shared output box and the section around it carry the same name, which makes
      // two landmarks with one name after a run that printed something. Give the inner
      // box its own name so the page keeps unique landmarks.
      const output = mounted.querySelector('#student-output');
      if (output) {
        output.removeAttribute('aria-labelledby');
        output.setAttribute('aria-label', 'The text your program printed in the last game');
      }
    },
  });
}
