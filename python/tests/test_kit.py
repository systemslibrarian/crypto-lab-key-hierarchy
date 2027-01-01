import io
import json
import random
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    CLOSED_MESSAGE,
    COLLUDE_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    MODULUS_BITS,
    NAMES,
    ONCE_MESSAGE,
    RETURN_MESSAGE,
    GameError,
    HierGame,
    ad_hoc,
    cases,
    deal,
    descendants,
    prime_assignment,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "server.py").read_text(encoding="utf-8")
GOOD = "def recover(oracle):\n    oracle.collude()\n    return {'key': '1'}\n"


def rng(seed):
    return random.Random(seed)


def game(exercise, seed):
    return HierGame(exercise, rng(seed))


def wins(exercise, source, seeds=range(4)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(game(exercise, s))[0] for s in seeds)


def play(source, exercise="ad-hoc", seed=0):
    return run_game.play(source, exercise, game(exercise, seed))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["recover"]


def gcd_divides(view):
    from math import gcd
    a, b = list(view["coalition"])
    return view["t"][view["target"]] % gcd(view["t"][a], view["t"][b]) == 0


class Replay:
    """An oracle that replays a view the page recorded."""

    def __init__(self, view):
        self.view = view

    def collude(self):
        return self.view


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        a = data["akl"]
        # The kit's own assignment code gives the page's t, and pow gives its keys (brief A, B).
        self.assertEqual(ad_hoc(2, 3), a["fig1"]["t"])
        self.assertEqual(prime_assignment(a["fig2"]["primes"]), a["fig2"]["t"])
        self.assertEqual(a["fig2"]["t"], [1, 130, 42, 4290, 2730, 2310])
        for key in ("fig1", "fig2"):
            self.assertEqual([pow(a["k0"], t, a["M"]) for t in a[key]["t"]], a[key]["K"])
        self.assertEqual(a["fig1"]["K"], [7, 49, 343, 2401, 1261, 2534])
        # Akl and Taylor's Fig. 1 break (1983, p. 243): K_Payroll^-2 * K_Lab = k0.
        self.assertEqual(pow(a["fig1"]["K"][3], -2, a["M"]) * a["fig1"]["K"][5] % a["M"], a["k0"])
        worked, control = load(WORKED), load(CONTROL)
        self.assertEqual(len(data["cases"]), 9)
        for case in data["cases"]:
            # The page's own games, replayed through the Python programs: the same answers.
            self.assertEqual(worked(Replay(case["worked"]["view"]))["key"], case["worked"]["answer"], case["exercise"])
            self.assertEqual(control(Replay(case["control"]["view"]))["key"], case["control"]["answer"], case["exercise"])
            self.assertFalse(case["control"]["won"])
            self.assertEqual(case["worked"]["won"], gcd_divides(case["worked"]["view"]), case["exercise"])

    def test_the_29_cases_and_the_gcd_route(self):
        self.assertEqual(len(cases()), 29)
        self.assertEqual(len([c for c in cases() if ad_hoc(2, 3)[c[2]] % __import__("math").gcd(ad_hoc(2, 3)[c[0]], ad_hoc(2, 3)[c[1]]) == 0]), 11)
        t = prime_assignment([2, 3, 5, 7, 11, 13])
        self.assertEqual(len([c for c in cases() if t[c[2]] % __import__("math").gcd(t[c[0]], t[c[1]]) == 0]), 0)

    def test_the_kit_deal_has_the_page_shape(self):
        for exercise in EXERCISES:
            view, key = deal(exercise, rng(3))
            M = int(view["M"])
            self.assertEqual(M.bit_length(), MODULUS_BITS)
            self.assertTrue(0 <= key < M)
            self.assertEqual(view["classes"], NAMES)
            members = list(view["coalition"])
            self.assertEqual(len(members), 2)
            for m in members:
                self.assertNotIn(view["target"], view["below"][m])
            self.assertEqual(view["below"]["Finance"], ["Finance", "Payroll", "Audit"])
            self.assertNotIn("k0", json.dumps(view))
        view, _ = deal("ad-hoc", rng(4))
        self.assertEqual((list(view["coalition"]), view["target"]), (["Payroll", "Lab"], "Director"))

    def test_worked_program_wins_exactly_as_predicted(self):
        self.assertEqual(wins("ad-hoc", WORKED), 4)
        self.assertEqual(wins("akl-taylor", WORKED), 0)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)
        outcomes = []
        for s in range(10):
            view, _ = deal("ad-hoc-any", rng(s))
            outcomes.append(gcd_divides(view))
            self.assertEqual(play(WORKED, "ad-hoc-any", s)[0], outcomes[-1], s)
        self.assertIn(True, outcomes)
        self.assertIn(False, outcomes)

    def test_collude_rules_and_sticky_failure(self):
        for bad in (1, [1], "x", {"a": 1}):
            g = game("ad-hoc", 1)
            with self.assertRaisesRegex(GameError, re.escape(COLLUDE_MESSAGE)):
                g.collude(bad)
            with self.assertRaisesRegex(GameError, re.escape(COLLUDE_MESSAGE)):
                g.collude()
        self.assertIn("coalition", game("ad-hoc", 1).collude([]))
        twice = game("akl-taylor", 1)
        twice.collude()
        with self.assertRaisesRegex(GameError, re.escape(ONCE_MESSAGE)):
            twice.collude()
        with self.assertRaisesRegex(GameError, re.escape(ONCE_MESSAGE)):
            twice.finish({"key": "1"})
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            game("ad-hoc-any", 1).finish({"key": "1"})
        M = game("ad-hoc", 1).collude()["M"]
        for answer in (None, 5, {"key": 1}, {"key": "-1"}, {"key": "01"}, {"key": "1.5"}, {"key": M}, {"key": ""}, {"key": "\u0661"}, {"k": "1"}, {"key": "1", "y": 2}):
            g = game("ad-hoc", 1)
            g.collude()
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = game("ad-hoc", 1)
        done.collude()
        done.finish({"key": "0"})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.collude()
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            HierGame("canonical", rng(1))
        self.assertEqual(descendants(0), {0, 1, 2, 3, 4, 5})

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "SystemRandom", wraps=game_module.secrets.SystemRandom) as source:
            HierGame("ad-hoc")
        source.assert_called_once_with()

    def test_oracle_offers_collude_and_nothing_else(self):
        probe = (
            "def recover(oracle):\n"
            "    assert dir(oracle) == ['collude'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: collude>', repr(oracle)\n"
            "    for name in ('_key', '_view', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.collude()\n"
            "    return {'key': '1'}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'HierGame':\n"
            "        return True\n"
            "    # The game's state: _key is an int and _view a dict. (Python 3.14 keeps dicts of\n"
            "    # interned names, '_key' -> '_key', which a test on the keys alone mistakes for the game.)\n"
            "    if type(value) is not dict:\n"
            "        return False\n"
            "    return type(value.get('_key')) is int and type(value.get('_view')) is dict\n"
            "def recover(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.collude()\n"
            "    return {'key': '1'}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        g = game("ad-hoc", 1)
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["recover"](g)
        self.assertIsNotNone(g)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def recover(oracle):\n    return oracle.key\n", "The oracle has no method 'key'. This game offers: collude."),
            ("def recover(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def recover(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: collude."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def recover(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'key': '1'}}\n"
        for before, call, message in (
            ("", "oracle.collude(1)", COLLUDE_MESSAGE),
            ("    oracle.collude()\n", "oracle.collude()", ONCE_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            g = game("akl-taylor", 1)
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "akl-taylor", g)
            with self.assertRaises(GameError):
                g.finish({"key": 1})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'k': 1}", RETURN_MESSAGE), ("[1]", RETURN_MESSAGE), ("{'key': 1, 'y': 2}", RETURN_MESSAGE),
                                ("{'key': 1}", RETURN_MESSAGE), ("{'key': '-1'}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def recover(oracle):\n    oracle.collude()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def recover(oracle):\n    v = await oracle.collude()\n    return {'key': '1'}\n"
        forgotten = "async def recover(oracle):\n    oracle.collude()\n    return {'key': '1'}\n"
        self.assertFalse(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.collude call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def recover(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef recover(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef recover(oracle):\n    time.sleep(3)\n    return {}\n", "ad-hoc", game("ad-hoc", 1), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "ad-hoc", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ad-hoc: 5/5 forbidden keys derived", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def recover(oracle) -> dict:\n    return oracle.key\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "ad-hoc-any", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'key'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "server.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
