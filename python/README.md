# Hash Hunt Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-hash-hunt/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/letter_swindle.py` and read it. It already reads the public facts and
   asks for a few digests.
2. Run it. It signs a dismissal letter and hands that same letter back, so it wins no games yet.

   ```sh
   python3 run_game.py starters/letter_swindle.py
   ```

3. Change it until it wins.

On Windows, type `py` instead of `python3`.

## The game

A committee has decided to dismiss Alice. It is willing to sign a **dismissal letter**,
and it would never sign a **recommendation letter**. Each letter has many wordings that
mean the same thing, and every wording has a number:

| Letter numbers | Meaning |
| --- | --- |
| 0 to 32,767 | Alice is dismissed from employment |
| 32,768 to 65,535 | Alice is recommended for promotion |

Every game draws a new case reference and a new HMAC-SHA-256 key that you never see. The
case reference stands in the first line of every letter of that game, and you see it only
in the letter texts that the committee shows **after** it has signed. So you cannot
compute a digest yourself before the signature: you ask `oracle.digests`. The committee
signs **only the leading 16 bits (2 bytes)** of the SHA-256 digest of the letter, not the
whole digest. These two bytes are the **short digest**.

Your program writes

```python
def forge(oracle) -> tuple[bytes, bytes]:
    ...
    return letter_text.encode("utf-8"), tag
```

and returns the text of a recommendation letter together with the tag the committee gave
you. You win a game when all four of these hold:

1. you had the committee sign one dismissal letter;
2. the letter you return is a recommendation letter of this case, byte for byte as
   `oracle.letter(number)` gave it, and you asked for its digest;
3. the two letters agree on their leading 16 bits, while their **whole** SHA-256 digests
   differ, so a committee that signed the whole digest would have refused;
4. the committee's own verifier accepts the tag on the letter you return.

An exception, a wrong return type or a broken rule ends the game as an error. An error is
never counted as a win.
As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## The oracle

| Call | Free? | When | What it gives you |
| --- | --- | --- | --- |
| `oracle.info()` | yes | any time | the public facts below |
| `oracle.digests(numbers)` | yes | before the signature | the **whole** 32-byte SHA-256 digest of each named letter |
| `oracle.sign(number)` | counted | once | the committee's 32-byte tag for one dismissal letter |
| `oracle.letter(number)` | yes | after the signature | the full text of one letter |

So the order is fixed: first every `oracle.digests` call, then `oracle.sign`, then
`oracle.letter`.

`oracle.info()` returns `bits` (16), `letters_per_type` (32,768),
`first_dismissal` (0), `first_recommendation` (32,768), `digest_budget` (2,048),
`digests_per_call` (512), `letter_budget` (8) and `signatures` (1).

The limits, the same here and on the page:

* `oracle.digests(numbers)` takes at most **512** letter numbers in one call, and the
  game hashes at most **2,048** letters in total.
* `oracle.digests(numbers)` works only before the signature, and
  `oracle.letter(number)` only after it.
* `oracle.letter(number)` shows at most **8** full letters in one game.
* `oracle.sign(number)` takes a dismissal number only (0 to 32,767), and the game allows
  **one** signature. It is the only counted call.
* A game allows at most **64** free calls in total.

## How many letters do you need?

There are 2^16 = 65,536 different short digests. Comparing one letter against one letter
gives 1 chance in 65,536. With 1,024 wordings of each kind there are 1,024 × 1,024
cross pairs, about 16 of which are expected to agree, so a match is almost certain. That
is the birthday shortcut: about the square root of the number of outputs, instead of all
of them. Looking for a recommendation letter that matches one fixed dismissal letter
would need about 65,536 tries, and the game gives you only 2,048 digests.

`run_game.py` prints what happened in each game, then your success rate with a 95%
interval. Add `--trials 20` to play more games.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the letters, the shortened digest, the committee's key and the rules.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself, against digests and tags computed
  with the OpenSSL command line and the published RFC 4231 HMAC vector. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching game on a deliberately shortened hash. Nothing here attacks full
SHA-256 or HMAC. The attack is Gideon Yuval's, from
[How to Swindle Rabin (1979)](https://doi.org/10.1080/0161-117991854025), Appendix B.
