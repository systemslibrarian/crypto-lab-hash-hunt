"""A worked answer: Yuval's two piles of letters.

Build many wordings of the letter the committee will sign, build many wordings of the
letter it never would, and wait until one of each has the same short digest.
"""


def forge(oracle) -> tuple[bytes, bytes]:
    facts = oracle.info()
    short = facts["bits"] // 8  # the committee signs this many leading bytes of the digest
    per_call = facts["digests_per_call"]
    first_recommendation = facts["first_recommendation"]
    each = facts["digest_budget"] // 2  # half of the letters we may hash, for each pile

    def key(digest):
        return digest[:short]  # the only part of the digest the committee ever signs

    # Pile 1: wordings of the dismissal letter, the one the committee agreed to
    # issue. Keep one letter number for every short digest that comes up.
    pile = {}
    for start in range(0, each, per_call):
        numbers = list(range(start, min(start + per_call, each)))
        for number, digest in zip(numbers, oracle.digests(numbers)):
            pile[key(digest)] = number

    # Pile 2: wordings of the recommendation letter. Stop at the first one whose short
    # digest already stands in pile 1. Those two letters are the swindle: the committee
    # signs its own dismissal letter, and the tag fits the recommendation as well.
    # (The committee shows a letter's text only after it has signed.)
    for start in range(0, each, per_call):
        numbers = [first_recommendation + i for i in range(start, min(start + per_call, each))]
        for number, digest in zip(numbers, oracle.digests(numbers)):
            if key(digest) in pile:
                tag = oracle.sign(pile[key(digest)])
                return oracle.letter(number).encode("utf-8"), tag

    # 1,024 letters of each kind give about 16 expected matching pairs, so this line
    # runs about once in ten million games. Nothing can be swindled then.
    tag = oracle.sign(0)
    return oracle.letter(0).encode("utf-8"), tag
