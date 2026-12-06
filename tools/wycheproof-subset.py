"""Cut a subset of the Wycheproof ML-DSA verify vectors.

Keeps the first PER_FLAG_SET tests (by tcId) of every distinct set of flags,
so every flag in the source file stays covered. Groups without a kept test are
dropped, and `numberOfTests` is updated.

Usage: python -I tools/wycheproof-subset.py <downloaded-dir> vectors
"""

import json
import sys
from pathlib import Path

PER_FLAG_SET = 4


def subset(source):
    seen = {}
    groups = []
    for group in source["testGroups"]:
        kept = []
        for test in group["tests"]:
            key = tuple(sorted(test["flags"]))
            if seen.get(key, 0) < PER_FLAG_SET:
                seen[key] = seen.get(key, 0) + 1
                kept.append(test)
        if kept:
            groups.append({**group, "tests": kept})
    out = {k: v for k, v in source.items() if k != "testGroups"}
    out["numberOfTests"] = sum(len(g["tests"]) for g in groups)
    out["testGroups"] = groups
    return out


def main():
    src_dir, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
    for variant in (44, 65, 87):
        name = f"mldsa_{variant}_verify_test.json"
        source = json.loads((src_dir / name).read_text(encoding="utf-8"))
        result = subset(source)
        (out_dir / name).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"{name}: {result['numberOfTests']} of {source['numberOfTests']} tests")


if __name__ == "__main__":
    main()
