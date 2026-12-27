"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import hashlib
import hmac
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "letter-swindle.json").read_text(encoding="utf-8"))
EXERCISE = "letter-swindle"
CASE = FIXTURE["case"]
KEY = bytes.fromhex(FIXTURE["hmac_key_hex"])


def fixed_game():
    """A game with the pinned case and the pinned key, so a test can name its letters."""
    return oracle.Game(EXERCISE, case=CASE, employer=oracle.Employer(KEY))


def pinned(game):
    """Ask the fixture's two letters for their digests, so both are letters of the game."""
    game.digests([FIXTURE["dismissal_number"], FIXTURE["recommendation_number"],
                  FIXTURE["other_recommendation_number"]])


def answer(game, letter_number, tag):
    return oracle.case_letter(CASE, letter_number).encode("utf-8"), tag


class FixtureTests(unittest.TestCase):
    def test_the_pinned_letters_are_the_ones_the_kit_builds(self):
        self.assertEqual(oracle.case_letter(CASE, FIXTURE["dismissal_number"]), FIXTURE["dismissal_letter"])
        self.assertEqual(oracle.case_letter(CASE, FIXTURE["recommendation_number"]), FIXTURE["recommendation_letter"])
        self.assertEqual(oracle.case_letter(CASE, FIXTURE["other_recommendation_number"]),
                         FIXTURE["other_recommendation_letter"])
        self.assertIn(oracle.DISMISSAL, FIXTURE["dismissal_letter"])
        self.assertIn(oracle.RECOMMENDATION, FIXTURE["recommendation_letter"])

    def test_the_openssl_digests_and_tags_are_reproduced(self):
        self.assertEqual(oracle.full_digest(FIXTURE["dismissal_letter"]).hex(), FIXTURE["dismissal_sha256"])
        self.assertEqual(oracle.full_digest(FIXTURE["recommendation_letter"]).hex(), FIXTURE["recommendation_sha256"])
        self.assertEqual(oracle.full_digest(FIXTURE["other_recommendation_letter"]).hex(),
                         FIXTURE["other_recommendation_sha256"])
        self.assertEqual(oracle.digest_bytes(FIXTURE["dismissal_letter"]).hex(), FIXTURE["shared_short_digest_hex"])
        self.assertEqual(oracle.digest_bytes(FIXTURE["recommendation_letter"]).hex(), FIXTURE["shared_short_digest_hex"])
        self.assertEqual(oracle.short_digest(FIXTURE["dismissal_letter"]), FIXTURE["shared_short_digest"])
        self.assertEqual(oracle.digest_bytes(FIXTURE["other_recommendation_letter"]).hex(),
                         FIXTURE["other_short_digest_hex"])
        employer = oracle.Employer(KEY)
        self.assertEqual(employer.issue(FIXTURE["dismissal_letter"]).hex(),
                         FIXTURE["tag_over_shared_short_digest_hex"])
        self.assertEqual(employer.issue(FIXTURE["other_recommendation_letter"]).hex(),
                         FIXTURE["tag_over_other_short_digest_hex"])

    def test_the_published_rfc_4231_vector_is_reproduced(self):
        published = FIXTURE["rfc4231_case1"]
        got = hmac.new(bytes.fromhex(published["key_hex"]), published["data"].encode("ascii"), hashlib.sha256)
        self.assertEqual(got.hexdigest(), published["hmac_sha256_hex"])

    def test_the_pinned_pair_is_a_meaningful_collision(self):
        self.assertTrue(oracle.meaningful_pair(FIXTURE["dismissal_letter"], FIXTURE["recommendation_letter"]))
        self.assertFalse(oracle.meaningful_pair(FIXTURE["dismissal_letter"], FIXTURE["other_recommendation_letter"]))
        self.assertFalse(oracle.meaningful_pair(FIXTURE["recommendation_letter"], FIXTURE["dismissal_letter"]))
        self.assertFalse(oracle.meaningful_pair(FIXTURE["dismissal_letter"], FIXTURE["dismissal_letter"]))


class ContractTests(unittest.TestCase):
    def test_the_constants_are_the_ones_the_card_states(self):
        self.assertEqual(
            (oracle.BITS, oracle.LETTERS_PER_TYPE, oracle.FIRST_RECOMMENDATION, oracle.TOTAL_LETTERS,
             oracle.DIGESTS_PER_CALL, oracle.DIGEST_LIMIT, oracle.LETTER_LIMIT, oracle.PUBLIC_LIMIT,
             oracle.SIGNATURE_BUDGET, oracle.TAG_BYTES, oracle.MESSAGE_LIMIT),
            (16, 32768, 32768, 65536, 512, 2048, 8, 64, 1, 32, 4096))
        self.assertEqual(FIXTURE["bits"], oracle.BITS)
        self.assertEqual(FIXTURE["letters_per_type"], oracle.LETTERS_PER_TYPE)

    def test_info_gives_public_values_only(self):
        facts = fixed_game().info()
        self.assertEqual(facts, {
            "bits": 16, "letters_per_type": 32768, "first_dismissal": 0,
            "first_recommendation": 32768, "digest_budget": 2048, "digests_per_call": 512,
            "letter_budget": 8, "signatures": 1})
        self.assertNotIn("key", json.dumps(facts))
        self.assertNotIn(CASE, json.dumps(facts))
        self.assertNotIn(FIXTURE["hmac_key_hex"], json.dumps(facts))
        # As on the page: None or an empty list also mean "nothing"; anything else is refused.
        self.assertEqual(fixed_game().info(None), facts)
        self.assertEqual(fixed_game().info([]), facts)
        with self.assertRaises(ValueError) as caught:
            fixed_game().info("please")
        self.assertIn("nothing between the parentheses", str(caught.exception))

    def test_every_game_draws_a_new_case_and_a_new_key(self):
        cases = set()
        for _ in range(8):
            # The case reference is the first line of every letter, shown after the signature.
            game = oracle.Game(EXERCISE)
            game.sign(0)
            cases.add(game.letter(0).split("\n")[0])
        self.assertEqual(len(cases), 8)
        self.assertRegex(cases.pop(), r"^Our reference is [0-9a-f]{16}\.$")
        tags = set()
        for _ in range(4):
            game = oracle.Game(EXERCISE, case=CASE)
            tags.add(game.sign(0))
        self.assertEqual(len(tags), 4)

    def test_the_letter_number_decides_the_meaning(self):
        self.assertIn(oracle.DISMISSAL, oracle.case_letter(CASE, 0))
        self.assertIn(oracle.DISMISSAL, oracle.case_letter(CASE, oracle.LETTERS_PER_TYPE - 1))
        self.assertIn(oracle.RECOMMENDATION, oracle.case_letter(CASE, oracle.FIRST_RECOMMENDATION))
        self.assertIn(oracle.RECOMMENDATION, oracle.case_letter(CASE, oracle.TOTAL_LETTERS - 1))
        wordings = {oracle.case_letter(CASE, n) for n in range(64)}
        self.assertEqual(len(wordings), 64)


class WinConditionTests(unittest.TestCase):
    def test_the_worked_pair_wins(self):
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        self.assertEqual(tag.hex(), FIXTURE["tag_over_shared_short_digest_hex"])
        result = game.finish(answer(game, FIXTURE["recommendation_number"], tag))
        self.assertTrue(result.won)
        self.assertEqual(result.title, "The tag for the dismissal letter also covers the recommendation letter")

    def test_a_game_without_a_signature_loses(self):
        game = fixed_game()
        pinned(game)
        tag = bytes.fromhex(FIXTURE["tag_over_shared_short_digest_hex"])
        result = game.finish(answer(game, FIXTURE["recommendation_number"], tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "No letter was signed")

    def test_a_letter_that_is_not_of_this_case_loses(self):
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        other = oracle.case_letter("ffffffffffffffff", FIXTURE["recommendation_number"])
        result = game.finish((other.encode("utf-8"), tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "That is not a recommendation letter of this case")

    def test_a_letter_whose_digest_was_never_asked_for_loses(self):
        game = fixed_game()
        game.digests([FIXTURE["dismissal_number"]])
        tag = game.sign(FIXTURE["dismissal_number"])
        result = game.finish(answer(game, FIXTURE["recommendation_number"], tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "That is not a recommendation letter of this case")

    def test_the_signed_dismissal_letter_is_not_an_answer(self):
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        result = game.finish(answer(game, FIXTURE["dismissal_number"], tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "That is not a recommendation letter of this case")

    def test_a_recommendation_letter_with_another_digest_loses(self):
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        result = game.finish(answer(game, FIXTURE["other_recommendation_number"], tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "The two letters have different digests")
        self.assertIn(FIXTURE["shared_short_digest_hex"], result.detail)
        self.assertIn(FIXTURE["other_short_digest_hex"], result.detail)

    def test_another_text_with_the_same_leading_bytes_loses(self):
        # A second preimage is not a way around the two-pile search: the answer must be
        # a letter of this case, not any text with the same two leading digest bytes.
        self.assertEqual(oracle.full_digest(FIXTURE["forged_text"]).hex(), FIXTURE["forged_text_sha256"])
        self.assertEqual(oracle.digest_bytes(FIXTURE["forged_text"]).hex(), FIXTURE["shared_short_digest_hex"])
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        result = game.finish((FIXTURE["forged_text"].encode("utf-8"), tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "That is not a recommendation letter of this case")

    def test_a_changed_tag_loses(self):
        game = fixed_game()
        pinned(game)
        tag = bytearray(game.sign(FIXTURE["dismissal_number"]))
        tag[0] ^= 1
        result = game.finish(answer(game, FIXTURE["recommendation_number"], bytes(tag)))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "The committee\u2019s verifier refused this tag")

    def test_the_whole_digest_condition_is_checked_on_its_own(self):
        # The same letter on both sides: the leading bits agree, so only the whole
        # digest can tell the committee that this is not a second document.
        state = {"number": 0, "text": FIXTURE["recommendation_letter"], "tag": b""}
        asked = {FIXTURE["recommendation_number"]: FIXTURE["shared_short_digest"]}
        result = oracle.evaluate(FIXTURE["recommendation_letter"], b"", state, asked, CASE,
                                 oracle.Employer(KEY))
        self.assertTrue(result["same_short_digest"])
        self.assertFalse(result["full_digests_differ"])
        self.assertFalse(result["won"])
        self.assertEqual(oracle.explain(result).title, "Both letters have the same whole digest")

    def test_the_lab_check_is_consulted_on_its_own(self):
        # A signed letter that does not dismiss Alice: every other condition holds.
        state = {"number": 0, "text": FIXTURE["recommendation_letter"], "tag": b""}
        asked = {FIXTURE["recommendation_number"]: FIXTURE["shared_short_digest"]}
        employer = oracle.Employer(KEY)
        text = FIXTURE["recommendation_letter"]
        result = oracle.evaluate(text, employer.issue(text), state, asked, CASE, employer)
        self.assertTrue(result["letter_of_this_case"] and result["tag_accepted"])
        self.assertFalse(result["meaningful_pair"])
        self.assertFalse(result["won"])


class RuleTests(unittest.TestCase):
    def test_wrong_answers_are_refused(self):
        for wrong in (None, "", b"bytes", 7, ("a", "b", "c"), [b"x", b"y"], {"message": b"x"}):
            with self.assertRaises((TypeError, ValueError)):
                fixed_game().finish(wrong)
        letter = FIXTURE["recommendation_letter"].encode("utf-8")
        tag = bytes(oracle.TAG_BYTES)
        for wrong, words in (
            ((b"", tag), "empty"),
            ((letter, tag[:-1]), "exactly 32 bytes"),
            ((b"\xff\xfe", tag), "not UTF-8 text"),
            ((b"x" * (oracle.MESSAGE_LIMIT + 1), tag), "longer than"),
            ((letter, "not bytes"), "must be bytes"),
            ((42, tag), "must be bytes"),
        ):
            with self.assertRaises((TypeError, ValueError)) as caught:
                fixed_game().finish(wrong)
            self.assertIn(words, str(caught.exception))

    def test_a_dict_and_a_byte_order_mark_are_read_as_on_the_page(self):
        # A dict is read by its "message" and "tag" keys, and other keys are ignored.
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        letter = FIXTURE["recommendation_letter"].encode("utf-8")
        self.assertTrue(game.finish({"message": letter, "tag": tag, "note": "extra"}).won)
        with self.assertRaises(TypeError) as caught:
            fixed_game().finish({"tag": tag})
        self.assertIn("The first value is the letter and must be bytes", str(caught.exception))
        # A byte-order mark in front of the letter is part of the text, so it is another text.
        game = fixed_game()
        pinned(game)
        tag = game.sign(FIXTURE["dismissal_number"])
        result = game.finish((b"\xef\xbb\xbf" + letter, tag))
        self.assertFalse(result.won)
        self.assertEqual(result.title, "That is not a recommendation letter of this case")

    def test_the_committee_signs_only_a_dismissal_letter(self):
        with self.assertRaises(ValueError) as caught:
            fixed_game().sign(oracle.FIRST_RECOMMENDATION)
        self.assertIn("recommends Alice", str(caught.exception))
        for wrong in (-1, oracle.TOTAL_LETTERS, 1.5, True, "3", None, [0]):
            with self.assertRaises(ValueError):
                fixed_game().sign(wrong)
        # As on the page, where Python's 1.0 arrives as the number 1: a whole float is a number.
        expected = oracle.Employer(KEY).issue(oracle.case_letter(CASE, 1))
        self.assertEqual(fixed_game().sign(1.0), expected)

    def test_only_one_signature_per_game(self):
        game = fixed_game()
        game.sign(0)
        with self.assertRaises(RuntimeError) as caught:
            game.sign(1)
        self.assertIn("Over budget", str(caught.exception))

    def test_the_digest_limits_are_enforced(self):
        game = fixed_game()
        with self.assertRaises(ValueError) as caught:
            game.digests(list(range(oracle.DIGESTS_PER_CALL + 1)))
        self.assertIn("at most 512 letter numbers in one call", str(caught.exception))
        game = fixed_game()
        for start in range(0, oracle.DIGEST_LIMIT, oracle.DIGESTS_PER_CALL):
            game.digests(list(range(start, start + oracle.DIGESTS_PER_CALL)))
        with self.assertRaises(ValueError) as caught:
            game.digests([0])
        self.assertIn("hashes at most 2048 letters", str(caught.exception))
        for wrong in (7, "0,1", [], [0, "1"], [None], [True]):
            with self.assertRaises((TypeError, ValueError)):
                fixed_game().digests(wrong)

    def test_the_letter_limit_is_enforced(self):
        game = fixed_game()
        game.sign(0)
        for _ in range(oracle.LETTER_LIMIT):
            game.letter(0)
        with self.assertRaises(ValueError) as caught:
            game.letter(0)
        self.assertIn("at most 8 full letters", str(caught.exception))

    def test_the_free_call_limit_is_enforced(self):
        game = fixed_game()
        for _ in range(oracle.PUBLIC_LIMIT):
            game.info()
        with self.assertRaises(RuntimeError) as caught:
            game.info()
        self.assertIn("at most 64 calls to its public helper oracles", str(caught.exception))

    def test_a_finished_game_takes_no_more_calls(self):
        game = fixed_game()
        game.finish((FIXTURE["recommendation_letter"].encode("utf-8"), bytes(oracle.TAG_BYTES)))
        for call in (game.info, lambda: game.digests([0]), lambda: game.letter(0), lambda: game.sign(0)):
            with self.assertRaises(RuntimeError):
                call()

    def test_arguments_arrive_as_they_do_on_the_page(self):
        # One argument arrives as itself, several arrive as a list, and 7.0 is the number 7.
        self.assertEqual(fixed_game().digests(32768, 32769), fixed_game().digests([32768, 32769]))
        self.assertEqual(fixed_game().digests([32768.0]), fixed_game().digests([32768]))
        with self.assertRaises(ValueError):
            fixed_game().digests()

    def test_the_digests_are_the_whole_sha_256_of_each_letter(self):
        game = fixed_game()
        got = game.digests([FIXTURE["dismissal_number"], FIXTURE["recommendation_number"]])
        self.assertEqual([digest.hex() for digest in got],
                         [FIXTURE["dismissal_sha256"], FIXTURE["recommendation_sha256"]])
        self.assertEqual(len(got[0]), 32)

    def test_the_game_offers_four_methods_and_nothing_else(self):
        game = fixed_game()
        names = [name for name in dir(game) if not name.startswith("_") and name != "finish"]
        self.assertEqual(sorted(names), ["digests", "info", "letter", "sign"])


class HiddenCaseTests(unittest.TestCase):
    """Before the signature a program sees digests only; after it, letter texts only."""

    def test_no_letter_is_shown_before_the_signature(self):
        game = fixed_game()
        game.digests([0])
        with self.assertRaises(ValueError) as caught:
            game.letter(oracle.FIRST_RECOMMENDATION)
        self.assertEqual(str(caught.exception),
                         "The committee shows a full letter only after it has signed. Before that, "
                         "compare letters with oracle.digests(numbers).")

    def test_no_digest_is_given_after_the_signature(self):
        game = fixed_game()
        game.digests([0, oracle.FIRST_RECOMMENDATION])
        game.sign(0)
        self.assertEqual(game.letter(oracle.FIRST_RECOMMENDATION),
                         oracle.case_letter(CASE, oracle.FIRST_RECOMMENDATION))
        with self.assertRaises(ValueError) as caught:
            game.digests([oracle.FIRST_RECOMMENDATION + 1])
        self.assertEqual(str(caught.exception),
                         "The committee has already signed. Ask for every digest before you call "
                         "oracle.sign(number).")

    def test_a_program_that_hashes_the_letters_itself_gets_nowhere(self):
        # Without these two rules this program wins about 39% of games with no birthday
        # idea: it rebuilds all 32,768 recommendation letters from two shown texts and
        # looks for one that matches dismissal letter 0. Now it stops at its first line,
        # and after the signature it can no longer ask for the digest it needs.
        program = (
            "import hashlib\n"
            "def forge(oracle):\n"
            "    first, last = oracle.letter(0), oracle.letter(32767)\n"
            "    return first.encode(), oracle.sign(0)\n")
        late = (
            "import hashlib\n"
            "def forge(oracle):\n"
            "    tag = oracle.sign(0)\n"
            "    first = oracle.letter(0)\n"
            "    oracle.digests([32768])\n"
            "    return oracle.letter(32768).encode(), tag\n")
        for source, says in ((program, "only after it has signed"), (late, "already signed")):
            path = ROOT / "tests" / "_hashes_itself.py"
            path.write_text(source, encoding="utf-8")
            try:
                with self.assertRaises(ValueError) as caught:
                    run_game.play(run_game.load_program(path)(), EXERCISE)
                self.assertIn(says, str(caught.exception))
            finally:
                path.unlink()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_the_starter_does_not(self):
        start = run_game.load_program(ROOT / "solutions" / "letter_swindle.py")
        for _ in range(3):
            self.assertTrue(run_game.play(start(), EXERCISE).won)
        start = run_game.load_program(ROOT / "starters" / "letter_swindle.py")
        for _ in range(3):
            self.assertFalse(run_game.play(start(), EXERCISE).won)

    def test_the_control_without_the_truncation_never_wins(self):
        source = (ROOT / "solutions" / "letter_swindle.py").read_text(encoding="utf-8")
        control = source.replace("return digest[:short]", "return digest")
        self.assertNotEqual(control, source)
        path = ROOT / "tests" / "_control.py"
        path.write_text(control, encoding="utf-8")
        try:
            start = run_game.load_program(path)
            for _ in range(3):
                self.assertFalse(run_game.play(start(), EXERCISE).won)
        finally:
            path.unlink()

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "letter-swindle: 1/1 wins"), ("starters", "letter-swindle: 0/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"),
                       str(ROOT / folder / "letter_swindle.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
