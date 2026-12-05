import unittest

from results import merge, score

F = lambda kf, inv, v, mech, sor="runtime": {"kfunc": kf, "invariant": inv, "verdict": v,
                                            "enforcement": mech, "static_or_runtime": sor}


class Score(unittest.TestCase):
    def test_merge_is_conservative(self):
        m = merge([F("k", "I1", "holds", ["lock"]), F("k", "I1", "unknown", ["unknown"], "static")])
        self.assertEqual(m["k", "I1"]["verdict"], "unknown")
        self.assertEqual(m["k", "I1"]["mechanisms"], {"lock"})
        self.assertEqual(m["k", "I1"]["static_or_runtime"], "unknown")

    def test_scores(self):
        truth = {("k", "I1"): {"verdict": "holds", "static_or_runtime": "runtime",
                               "mechanisms": {"lock", "scx_error"}, "notes": ""},
                 ("k", "I2"): {"verdict": "not_applicable", "static_or_runtime": "n/a",
                               "mechanisms": set(), "notes": ""}}
        tool = merge([F("k", "I1", "holds", ["lock", "guard"])])
        tests = [{"test": "fail/I1_x.bpf.c", "kfunc": "k", "invariant": "I1", "expect": "runtime_error",
                  "outcome": "runtime_error", "pass": True}]
        s = score(tool, truth, tests)
        self.assertEqual(s["mech"], (1, 1, 1))  # lock / guard / scx_error
        self.assertEqual((s["covered"], s["applicable"]), (1, 1))
        self.assertEqual(s["agree"], (1, 1))
        self.assertEqual(s["confusion"]["not_applicable", "unknown"], 1)
        self.assertEqual((s["tests"][0]["gt"], s["tests"][0]["tool"]), ("yes", "no"))
        self.assertEqual(len(s["mismatches"]), 1)


if __name__ == "__main__":
    unittest.main()
