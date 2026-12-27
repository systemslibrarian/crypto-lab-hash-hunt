"""Starter for the Hash Hunt swindle.

Run it unchanged. It signs a dismissal letter and hands that same letter back, so the
committee cannot be fooled and you win no games:

    python3 run_game.py starters/letter_swindle.py

Then change it until it wins.
"""


def forge(oracle) -> tuple[bytes, bytes]:
    facts = oracle.info()
    short = facts["bits"] // 8  # the committee signs this many leading bytes of the digest
    first_recommendation = facts["first_recommendation"]

    print("dismissal letters:     0 to", first_recommendation - 1)
    print("recommendation letters:", first_recommendation, "to", 2 * first_recommendation - 1)
    print("you may hash", facts["digest_budget"], "letters,", facts["digests_per_call"], "per call")

    # One small batch, to show what oracle.digests(numbers) gives you.
    numbers = [0, 1, 2]
    digests = oracle.digests(numbers)
    for number, digest in zip(numbers, digests):
        print("letter", number, "whole SHA-256:", digest.hex(), "- signed part:", digest[:short].hex())

    # TODO: find one dismissal letter and one recommendation letter that the committee's
    # short digest cannot tell apart. Have the committee sign that dismissal letter, and
    # return the recommendation letter together with the tag you were given.

    # For now: sign dismissal letter 0 and return that same letter. The committee shows
    # the text of a letter only after it has signed, so sign first.
    tag = oracle.sign(0)
    return oracle.letter(0).encode("utf-8"), tag
