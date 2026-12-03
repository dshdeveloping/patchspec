#!/usr/bin/env python3
"""run_matrix.py — 把「补丁表 + 期望判定」当测试跑。

这是本项目自己的回归测试：语料升级、内核改动之后，跑这一条命令就知道
每条补丁还在不在、漂了多少、判定有没有变。

用法:
    python3 tools/run_matrix.py            # 跑全部用例，任何偏差 -> 退出码 1
    python3 tools/run_matrix.py --update   # 用当前真实结果重写 matrix.json（只在确认新结果正确时用）
    python3 tools/run_matrix.py --json     # 机器可读输出
"""

import argparse
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KERNEL = ROOT / "patchspec" / "patchspec.py"
MATRIX = Path(__file__).resolve().parent / "matrix.json"


def load_kernel():
    if not KERNEL.is_file():
        sys.exit("找不到内核: %s" % KERNEL)
    spec = importlib.util.spec_from_file_location("patchspec_kernel", KERNEL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_case(k, case, spec_cache):
    spec_path = ROOT / case["spec"]
    if spec_path not in spec_cache:
        spec_cache[spec_path] = k.load_spec(spec_path)
    spec = spec_cache[spec_path]
    target = ROOT / case["target"]
    if not target.is_file():
        return {"error": "target 不存在: %s" % target}
    rep = k.run_check(spec, target.read_bytes(), case.get("ignore_hash", True))
    statuses = {p["id"]: p["status"] for p in rep["patches"]}
    deltas = {p["id"]: p.get("delta") for p in rep["patches"]}
    return {"statuses": statuses, "deltas": deltas, "rc": k.exit_code(rep)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    k = load_kernel()
    cases = json.loads(MATRIX.read_text(encoding="utf-8"))["cases"]
    spec_cache = {}
    failures = 0
    rows = []
    updated = []

    for case in cases:
        got = run_case(k, case, spec_cache)
        if a.update:
            updated.append({**case, "expect": {kk: got[kk] for kk in ("statuses", "deltas", "rc")}})
            continue
        if "error" in got:
            print("ERROR %s: %s" % (case["name"], got["error"]))
            failures += 1
            continue
        want = case["expect"]
        bad = []
        if got["rc"] != want["rc"]:
            bad.append("rc %s != 期望 %s" % (got["rc"], want["rc"]))
        for pid, st in want["statuses"].items():
            if got["statuses"].get(pid) != st:
                bad.append("%s: %s != 期望 %s" % (pid, got["statuses"].get(pid), st))
        d = want.get("deltas") or {}
        for pid, delta in d.items():
            if d and got["deltas"].get(pid) != delta:
                bad.append("%s delta %s != 期望 %s" % (pid, got["deltas"].get(pid), delta))
        rows.append((case["name"], got, bad))
        if bad:
            failures += 1

    if a.update:
        MATRIX.write_text(
            json.dumps({"cases": updated}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print("已写入 %s（%d 个用例）" % (MATRIX, len(updated)))
        return 0

    if a.json:
        print(json.dumps(
            [{"case": n, "got": g, "mismatch": b} for n, g, b in rows],
            ensure_ascii=False, indent=2))
    else:
        width = max(len(n) for n, _, _ in rows) if rows else 10
        for name, got, bad in rows:
            mark = "FAIL" if bad else "ok  "
            detail = " | ".join("%s=%s" % (k, v) for k, v in got["statuses"].items())
            print("%s %-*s rc=%d  %s" % (mark, width, name, got["rc"], detail))
            for b in bad:
                print("       - %s" % b)
        print("\n%d 个用例，%d 个与预期不符" % (len(rows), failures))

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
