import unittest
from score import compare, score

def row(variant, ids, tokens=100):
    return dict(case_id="case", trial="1", mode="comparison", variant=variant, skill=None,
                base_sha="same", model="model", effort="high", runtime="cli", tool_profile="same",
                budget="same", scope_id="scope", findings=[dict(id=x,status="valid") for x in ids],
                input_tokens=tokens, output_tokens=100, ground_truth_ids=["a","b"])

class BenchmarkTests(unittest.TestCase):
    def test_matched(self):
        r=compare([row("baseline",["a"]), row("v01",["a"]), row("v02",["a","b"],200)])
        self.assertEqual(r["comparable_count"],1)
        p=r["matched_trials"][0]["pairs"]["baseline vs v02"]
        self.assertEqual(p["jaccard"],0.5)
        self.assertEqual(p["only_second"],["b"])
        self.assertEqual(p["token_delta_second_minus_first"],100)
    def test_incomplete(self):
        self.assertEqual(compare([row("baseline",[])])["comparable_count"],0)
    def test_mismatch(self):
        a,b,c=row("baseline",[]),row("v01",[]),row("v02",[])
        c["model"]="different"
        with self.assertRaises(ValueError): compare([a,b,c])
    def test_unknown(self):
        a=row("baseline",[]);a["input_tokens"]=None
        self.assertIsNone(score(a)["tokens"])
    def test_duplicate(self):
        a=row("baseline",["a","a"])
        with self.assertRaises(ValueError): score(a)

if __name__=="__main__":
    unittest.main()
