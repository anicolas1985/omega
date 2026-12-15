#!/usr/bin/env python3
"""Score manually adjudicated, sanitized benchmark records. Standard library only."""
import json
import pathlib
import sys
from itertools import combinations

VARIANTS = {"baseline", "v01", "v02"}
MATCH = ("base_sha", "model", "effort", "runtime", "tool_profile", "budget", "scope_id")

def div(n, d):
    return n / d if d else None

def score(row):
    statuses = {}
    for finding in row["findings"]:
        key, status = finding["id"], finding["status"]
        if not isinstance(key, str) or not key or status not in {"valid", "false", "unverified"} or key in statuses:
            raise ValueError("invalid or duplicate finding")
        statuses[key] = status
    valid = {k for k, v in statuses.items() if v == "valid"}
    false = sum(v == "false" for v in statuses.values())
    unknown = sum(v == "unverified" for v in statuses.values())
    truth = row.get("ground_truth_ids")
    if truth is not None and (not isinstance(truth, list) or any(not isinstance(x, str) for x in truth) or len(set(truth)) != len(truth)):
        raise ValueError("invalid ground truth")
    values = [row.get(k) for k in ("input_tokens", "output_tokens", "cached_tokens", "elapsed_seconds")]
    if any(v is not None and (type(v) not in (int, float) or v < 0) for v in values):
        raise ValueError("invalid metrics")
    tokens = sum(values[:2]) if all(v is not None for v in values[:2]) else None
    return {"valid_ids": sorted(valid), "valid": len(valid), "false": false, "unverified": unknown,
            "precision_adjudicated": div(len(valid), len(valid)+false),
            "recall_closed_fixture": div(len(valid & set(truth)), len(truth)) if truth is not None else None,
            "tokens": tokens, "cached_tokens": values[2], "elapsed_seconds": values[3],
            "valid_per_1000_tokens": div(len(valid)*1000, tokens) if tokens is not None else None}

def compare(rows):
    groups, secondary, seen = {}, [], set()
    for row in rows:
        if row["variant"] not in VARIANTS or row["mode"] not in {"comparison", "individual", "ablation"}:
            raise ValueError("unknown variant or mode")
        if any(not isinstance(row.get(k), str) or not row[k] or row[k] == "REPLACE" for k in (*MATCH, "case_id", "trial")):
            raise ValueError("missing comparison metadata")
        key = (row["case_id"], row["trial"], row["mode"], row["variant"], row.get("skill"))
        if key in seen:
            raise ValueError("duplicate run")
        seen.add(key)
        metrics = score(row)
        if row["mode"] != "comparison":
            if row["variant"] != "v02" or not row.get("skill"):
                raise ValueError("secondary run needs v02 and skill")
            secondary.append({"case": row["case_id"], "trial": row["trial"], "mode": row["mode"], "skill": row["skill"], "metrics": metrics, "metadata": {k: row[k] for k in MATCH}})
            continue
        if row.get("skill") is not None:
            raise ValueError("comparison must not force one skill")
        groups.setdefault((row["case_id"], row["trial"]), {})[row["variant"]] = (row, metrics)
    out = []
    for (case, trial), group in sorted(groups.items()):
        entry = {"case": case, "trial": trial, "metrics": {v: m for v, (_, m) in group.items()}}
        if set(group) != VARIANTS:
            entry["status"] = "incomplete"
        else:
            ref = group["baseline"][0]
            for row, _ in group.values():
                if any(row[k] != ref[k] for k in MATCH) or row.get("ground_truth_ids") != ref.get("ground_truth_ids"):
                    raise ValueError("mismatched trial " + case + "/" + trial)
            entry["status"] = "comparable"
            pairs = {}
            for a, b in combinations(sorted(group), 2):
                ma, mb = group[a][1], group[b][1]
                x, y = set(ma["valid_ids"]), set(mb["valid_ids"])
                ta, tb = ma["tokens"], mb["tokens"]
                pairs[a+" vs "+b] = {"jaccard": div(len(x & y), len(x | y)), "only_first": sorted(x-y), "only_second": sorted(y-x), "token_delta_second_minus_first": tb-ta if ta is not None and tb is not None else None}
            entry["pairs"] = pairs
        out.append(entry)
    return {"matched_trials": out, "secondary_runs": secondary, "comparable_count": sum(x["status"] == "comparable" for x in out)}

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: score.py RESULTS_DIRECTORY")
    paths = sorted(pathlib.Path(sys.argv[1]).glob("*.json"))
    if not paths:
        raise SystemExit("no result records")
    rows = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
    print(json.dumps(compare(rows), ensure_ascii=False, indent=2, allow_nan=False))

if __name__ == "__main__":
    main()
