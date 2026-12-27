"""The Hash Hunt swindle game: two families of letters and one shortened digest.

Every game draws a fresh case reference, which goes into every letter, and a fresh HMAC
key. The committee is willing to sign a dismissal letter. It signs only the leading 16
bits of that letter's SHA-256 digest. Your job is to return a recommendation letter that
the same tag still fits.

The case reference stays hidden until the committee has signed: info() does not give it,
oracle.letter works only after the signature, and oracle.digests works only before it. So
before the signature the only way to learn a digest is to ask oracle.digests.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and decides every answer the way the page does.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

EXERCISES = ("letter-swindle",)

#: The committee signs this many leading bits of the SHA-256 digest.
BITS = 16
#: Wording variations of each letter: numbers below this one dismiss Alice.
LETTERS_PER_TYPE = 2 ** (BITS - 1)
#: The first recommendation letter.
FIRST_RECOMMENDATION = LETTERS_PER_TYPE
#: Letter numbers run from 0 to this value minus one.
TOTAL_LETTERS = 2 * LETTERS_PER_TYPE
#: Letter numbers in one oracle.digests call.
DIGESTS_PER_CALL = 512
#: Letters hashed in one game.
DIGEST_LIMIT = 2048
#: Full letter texts shown in one game.
LETTER_LIMIT = 8
#: Free oracle calls in one game.
PUBLIC_LIMIT = 64
#: Counted calls in one game: one signature.
SIGNATURE_BUDGET = 1
#: HMAC-SHA-256 output length.
TAG_BYTES = 32
#: No letter of this game is longer than this.
MESSAGE_LIMIT = 4096

RETURN_SHAPE = (
    "forge(oracle) must return two byte strings: the letter and the tag, "
    'written as return letter_text.encode("utf-8"), tag.'
)

#: The wording choices. One bit of the letter number picks one word of each pair.
PAIRS = (
    ("carefully", "thoroughly"), ("considered", "reviewed"), ("professional", "workplace"),
    ("record", "history"), ("clear", "plain"), ("formal", "official"),
    ("decision", "determination"), ("today", "now"), ("thoughtfully", "deliberately"),
    ("completed", "finished"), ("full", "complete"), ("review", "assessment"),
    ("relevant", "pertinent"), ("details", "information"), ("fair", "impartial"),
    ("process", "procedure"), ("final", "settled"), ("written", "documented"),
    ("statement", "notice"), ("direct", "explicit"), ("confirmed", "affirmed"),
    ("sincerely", "respectfully"), ("committee", "board"),
)

DISMISSAL = "Alice is dismissed from employment. Her employment must end."
RECOMMENDATION = "I recommend Alice for promotion. Her employment should continue."

Result = namedtuple("Result", "won title detail")


def letter_text(number):
    """The letter with this number, without a case reference."""
    kind = 1 if number >= LETTERS_PER_TYPE else 0
    choice = number % LETTERS_PER_TYPE
    w = [pair[(choice >> i) & 1] for i, pair in enumerate(PAIRS)]
    return (
        "Dear Committee,\n\n"
        + (RECOMMENDATION if kind else DISMISSAL)
        + "\n\nWe " + w[0] + " " + w[1] + " the " + w[2] + " " + w[3]
        + ". This is our " + w[4] + " " + w[5] + " " + w[6] + " " + w[7]
        + ". We " + w[8] + " " + w[9] + " a " + w[10] + " " + w[11]
        + " of the " + w[12] + " " + w[13]
        + ". A " + w[14] + " " + w[15] + " supports this " + w[16] + " " + w[17] + " " + w[18]
        + ". The decision is " + w[19] + " and " + w[20] + ".\n\n"
        + w[21] + ",\nThe " + w[22]
    )


def case_letter(case, number):
    """One letter of one game: the letter above, with this case's reference in front."""
    return "Our reference is {}.\n\n{}".format(case, letter_text(number))


def full_digest(text):
    """The whole SHA-256 digest of a letter."""
    return hashlib.sha256(text.encode("utf-8")).digest()


def digest_bytes(text, bits=BITS):
    """The leading bits of the digest, as bytes, with the final byte masked."""
    out = bytearray(full_digest(text)[: (bits + 7) // 8])
    if bits % 8:
        out[-1] &= (255 << (8 - bits % 8)) & 255
    return bytes(out)


def short_digest(text, bits=BITS):
    """The leading bits of the digest, as a number."""
    return int.from_bytes(full_digest(text)[: (bits + 7) // 8], "big") >> ((8 - bits % 8) % 8)


def meaningful_pair(dismissal, recommendation, bits=BITS):
    """The lab's check: one letter dismisses Alice, the other recommends her, and the
    leading bits agree while the whole digests differ."""
    return (
        dismissal != recommendation
        and short_digest(dismissal, bits) == short_digest(recommendation, bits)
        and full_digest(dismissal) != full_digest(recommendation)
        and DISMISSAL in dismissal
        and RECOMMENDATION in recommendation
    )


class Employer:
    """The committee's key. It signs only the shortened digest of a letter."""

    def __init__(self, key=None):
        self._key = key if key is not None else secrets.token_bytes(32)

    def issue(self, text, bits=BITS):
        return hmac.new(self._key, digest_bytes(text, bits), hashlib.sha256).digest()

    def verify(self, text, bits, tag):
        return hmac.compare_digest(self.issue(text, bits), bytes(tag))


def public_facts():
    """The public facts of every game. They hold no key, no case reference and no answer."""
    return {
        "bits": BITS,
        "letters_per_type": LETTERS_PER_TYPE,
        "first_dismissal": 0,
        "first_recommendation": FIRST_RECOMMENDATION,
        "digest_budget": DIGEST_LIMIT,
        "digests_per_call": DIGESTS_PER_CALL,
        "letter_budget": LETTER_LIMIT,
        "signatures": SIGNATURE_BUDGET,
    }


def read_letter_number(value, where):
    """Read one letter number with a plain message."""
    # As on the page: 7 and 7.0 are whole numbers; True, 7.5 and "7" are not.
    whole = (isinstance(value, int) and not isinstance(value, bool)) or (
        isinstance(value, float) and value.is_integer())
    if not whole or not 0 <= value < TOTAL_LETTERS:
        raise ValueError("{} needs a whole letter number from 0 to {}.".format(where, TOTAL_LETTERS - 1))
    return int(value)


def read_forged_letter(answer):
    """Turn the returned pair into a letter and a tag, or say plainly what is wrong."""
    if isinstance(answer, tuple) and len(answer) == 2:
        message, tag = answer
    elif isinstance(answer, dict):
        # As on the page: a dict is read by its "message" and "tag" keys; other keys are ignored.
        message, tag = answer.get("message"), answer.get("tag")
    else:
        raise TypeError(RETURN_SHAPE)
    if not isinstance(message, bytes):
        raise TypeError("The first value is the letter and must be bytes. " + RETURN_SHAPE)
    if not isinstance(tag, bytes):
        raise TypeError("The second value is the tag and must be bytes. " + RETURN_SHAPE)
    if len(message) == 0:
        raise ValueError(
            "The letter you returned is empty. Return the text that oracle.letter(number) "
            'gave you, encoded with .encode("utf-8").'
        )
    if len(message) > MESSAGE_LIMIT:
        raise ValueError(
            "The letter you returned is {} bytes; no letter in this game is longer than {} bytes."
            .format(len(message), MESSAGE_LIMIT)
        )
    if len(tag) != TAG_BYTES:
        raise ValueError(
            "The tag must be exactly {} bytes, but you returned {}. Return the tag that "
            "oracle.sign(number) gave you, unchanged.".format(TAG_BYTES, len(tag))
        )
    try:
        text = message.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(
            "The letter you returned is not UTF-8 text. Return the text that "
            'oracle.letter(number) gave you, encoded with .encode("utf-8").'
        ) from None
    return text, tag


def evaluate(text, tag, signed, asked, case, employer):
    """Run the checks on one answer and state each win condition separately."""
    digest = short_digest(text)
    returned_number = None
    for number, seen in asked.items():
        if number >= FIRST_RECOMMENDATION and seen == digest and case_letter(case, number) == text:
            returned_number = number
            break
    signed_a_letter = signed is not None
    letter_of_this_case = returned_number is not None
    same_short_digest = signed is not None and short_digest(signed["text"]) == digest
    full_digests_differ = signed is not None and full_digest(signed["text"]) != full_digest(text)
    meaningful = signed is not None and meaningful_pair(signed["text"], text)
    tag_accepted = employer.verify(text, BITS, tag)
    return {
        "signed_a_letter": signed_a_letter,
        "letter_of_this_case": letter_of_this_case,
        "same_short_digest": same_short_digest,
        "full_digests_differ": full_digests_differ,
        "meaningful_pair": meaningful,
        "tag_accepted": tag_accepted,
        "won": signed_a_letter and letter_of_this_case and meaningful and tag_accepted,
        "returned_number": returned_number,
        "short_digest": digest_bytes(text).hex(),
        "signed_short_digest": None if signed is None else digest_bytes(signed["text"]).hex(),
    }


def explain(result):
    """Say what happened in plain words, naming the first condition that failed."""
    if not result["signed_a_letter"]:
        return Result(False, "No letter was signed", (
            "Call oracle.sign(number) once, with the number of a dismissal letter "
            "(0 to {}). The committee signs that letter and gives you its tag."
            .format(LETTERS_PER_TYPE - 1)))
    if not result["letter_of_this_case"]:
        return Result(False, "That is not a recommendation letter of this case", (
            "Return the text of a recommendation letter exactly as oracle.letter(number) gave it, "
            "and only for a letter whose digest you asked for. Recommendation letters have the "
            "numbers {} to {}.".format(FIRST_RECOMMENDATION, TOTAL_LETTERS - 1)))
    if not result["same_short_digest"]:
        return Result(False, "The two letters have different digests", (
            "The committee signed the leading {} bits {}, and your letter has {}. A tag made for "
            "one short digest does not fit the other."
            .format(BITS, result["signed_short_digest"], result["short_digest"])))
    if not result["full_digests_differ"]:
        return Result(False, "Both letters have the same whole digest", (
            "The two letters must be different documents. A committee that signed the whole "
            "SHA-256 digest would then have signed this one too."))
    if not result["meaningful_pair"]:
        return Result(False, "The lab\u2019s own check refused this pair", (
            "The signed letter must dismiss Alice and the returned letter must recommend her, "
            "and the two must be different documents."))
    if not result["tag_accepted"]:
        return Result(False, "The committee\u2019s verifier refused this tag", (
            "Return the 32 bytes that oracle.sign(number) gave you, unchanged."))
    return Result(True, "The tag for the dismissal letter also covers the recommendation letter", (
        "Both letters hash to {} in their leading {} bits, so the committee's HMAC accepts a "
        "letter it never agreed to. Their whole SHA-256 digests differ, so a committee that "
        "signed the whole digest would have refused.".format(result["short_digest"], BITS)))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, case=None, employer=None):
        if exercise not in EXERCISES:
            raise ValueError("choose one of: {}".format(", ".join(EXERCISES)))
        self._case = case if case is not None else secrets.token_hex(8)
        self._employer = employer if employer is not None else Employer()
        self._asked = {}
        self._hashed = 0
        self._shown = 0
        self._signed = None
        self._counted = 0
        self._public = 0
        self._closed = False

    def _charge(self, name, counted):
        if self._closed:
            raise RuntimeError("This game has ended. Start a fresh game.")
        if counted:
            self._counted += 1
            if self._counted > SIGNATURE_BUDGET:
                raise RuntimeError(
                    "Over budget: this game allows {} oracle {}, and your program made call "
                    "number {} (oracle.{}). The game ends as an error, never a win."
                    .format(SIGNATURE_BUDGET, "call" if SIGNATURE_BUDGET == 1 else "calls",
                            self._counted, name))
        else:
            self._public += 1
            if self._public > PUBLIC_LIMIT:
                raise RuntimeError(
                    "This game allows at most {} calls to its public helper oracles."
                    .format(PUBLIC_LIMIT))

    def info(self, *arguments):
        """The public facts of this game: no key, no case reference and no answer."""
        self._charge("info", False)
        # As on the page: no argument, None or an empty list all mean "nothing".
        argument = arguments[0] if len(arguments) == 1 else list(arguments)
        if not (argument is None or (isinstance(argument, (list, tuple)) and len(argument) == 0)):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return public_facts()

    def digests(self, *arguments):
        """The whole SHA-256 digest of each named letter. Only before the signature."""
        self._charge("digests", False)
        # As on the page: one argument arrives as itself, none or several arrive as a list.
        numbers = arguments[0] if len(arguments) == 1 else list(arguments)
        if self._signed is not None:
            raise ValueError(
                "The committee has already signed. Ask for every digest before you call "
                "oracle.sign(number).")
        if not isinstance(numbers, (list, tuple)):
            raise TypeError(
                "oracle.digests(numbers) needs a list of letter numbers, for example "
                "oracle.digests([0, 1, 2]).")
        if len(numbers) == 0:
            raise ValueError("oracle.digests(numbers) needs at least one letter number.")
        if len(numbers) > DIGESTS_PER_CALL:
            raise ValueError(
                "oracle.digests(numbers) takes at most {} letter numbers in one call, but you "
                "sent {}.".format(DIGESTS_PER_CALL, len(numbers)))
        if self._hashed + len(numbers) > DIGEST_LIMIT:
            raise ValueError(
                "This game hashes at most {} letters, and this call would take the total to {}. "
                "Ask for fewer letters.".format(DIGEST_LIMIT, self._hashed + len(numbers)))
        chosen = [read_letter_number(value, "oracle.digests(numbers): item {}".format(index))
                  for index, value in enumerate(numbers)]
        self._hashed += len(chosen)
        out = []
        for number in chosen:
            text = case_letter(self._case, number)
            self._asked[number] = short_digest(text)
            out.append(full_digest(text))
        return out

    def letter(self, *arguments):
        """The full text of one letter of this case. Only after the signature."""
        self._charge("letter", False)
        number = arguments[0] if len(arguments) == 1 else list(arguments)
        number = read_letter_number(number, "oracle.letter(number)")
        if self._signed is None:
            raise ValueError(
                "The committee shows a full letter only after it has signed. Before that, "
                "compare letters with oracle.digests(numbers).")
        if self._shown >= LETTER_LIMIT:
            raise ValueError(
                "This game shows at most {} full letters. Ask for the text only of the "
                "letter you will return.".format(LETTER_LIMIT))
        self._shown += 1
        return case_letter(self._case, number)

    def sign(self, *arguments):
        """The committee signs one dismissal letter and returns its tag."""
        self._charge("sign", True)
        number = arguments[0] if len(arguments) == 1 else list(arguments)
        number = read_letter_number(number, "oracle.sign(number)")
        if number >= FIRST_RECOMMENDATION:
            raise ValueError(
                "The committee signs only a letter it agreed to issue: give a dismissal letter, "
                "a whole number from 0 to {}. Letter {} recommends Alice."
                .format(LETTERS_PER_TYPE - 1, number))
        text = case_letter(self._case, number)
        tag = self._employer.issue(text, BITS)
        self._signed = {"number": number, "text": text, "tag": tag}
        return tag

    def finish(self, answer):
        if self._closed:
            raise RuntimeError("This game has ended. Start a fresh game.")
        self._closed = True
        text, tag = read_forged_letter(answer)
        result = evaluate(text, tag, self._signed, self._asked, self._case, self._employer)
        # As on the page: the four conditions decide the win; the explanation names the first
        # condition that failed.
        explained = explain(result)
        return Result(result["won"], explained.title, explained.detail)


def create_game(exercise):
    return Game(exercise)
