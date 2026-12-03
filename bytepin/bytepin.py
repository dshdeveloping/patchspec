#!/usr/bin/env python3
"""bytepin — 把补丁表当测试跑。

核心：一条补丁 = 一段带通配的旧字节(pattern) + 新字节 + 可选上下文。
检查时在新版本里重新定位 pattern，输出 ok / drifted / lost / ambiguous，
并给出漂移距离与重定位后的偏移。
"""
from __future__ import annotations

import argparse
import json
import os
import sys

WILD = {"??", "?", "**"}


class SpecError(Exception):
    pass


def parse_hex(text):
    """'0f 85 ?? ?? ?? ??' -> (bytes, mask)，mask 非零处表示该字节必须匹配。"""
    toks = text.replace(",", " ").replace("-", " ").split()
    out, mask = bytearray(), bytearray()
    for t in toks:
        if t in WILD:
            out.append(0)
            mask.append(0)
            continue
        if len(t) % 2:
            raise SpecError(f"odd-length hex token: {t!r}")
        for i in range(0, len(t), 2):
            chunk = t[i:i + 2]
            try:
                out.append(int(chunk, 16))
            except ValueError:
                raise SpecError(f"bad hex byte: {chunk!r}")
            mask.append(0xFF)
    if not out:
        raise SpecError("empty pattern")
    return bytes(out), bytes(mask)


def matches_at(data, pos, pattern, mask):
    for k, m in enumerate(mask):
        if m and data[pos + k] != pattern[k]:
            return False
    return True


def scan(data, pattern, mask, limit=32):
    """返回 pattern 在 data 中的所有起始偏移（最多 limit 个）。"""
    n = len(pattern)
    if not n or len(data) < n:
        return []
    lead = next((k for k, m in enumerate(mask) if m), None)
    if lead is None:  # 全通配，无法定位
        return []
    needle = bytes([pattern[lead]])
    hits = []
    pos = data.find(needle)
    while pos != -1:
        base = pos - lead
        if 0 <= base <= len(data) - n and matches_at(data, base, pattern, mask):
            hits.append(base)
            if len(hits) >= limit:
                break
        pos = data.find(needle, pos + 1)
    return hits


def check_one(patch, data, limit=32):
    pattern, mask = parse_hex(patch["old"])
    hits = scan(data, pattern, mask, limit)

    before = parse_hex(patch["before"])[0] if patch.get("before") else None
    after = parse_hex(patch["after"])[0] if patch.get("after") else None
    if before is not None or after is not None:
        kept = []
        for h in hits:
            if before is not None:
                if h < len(before) or data[h - len(before):h] != before:
                    continue
            if after is not None:
                end = h + len(pattern)
                if data[end:end + len(after)] != after:
                    continue
            kept.append(h)
        hits = kept

    expect = patch.get("expect")
    res = {"id": patch["id"], "size": len(pattern), "hits": hits, "expect": expect}
    if not hits:
        res["status"] = "lost"
    elif len(hits) > 1:
        res["status"] = "ambiguous"
    elif expect is None:
        res["status"] = "found"
    elif hits[0] == expect:
        res["status"] = "ok"
    else:
        res["status"] = "drifted"
        res["delta"] = hits[0] - expect
    return res


def apply_one(data, patch, res):
    if res["status"] not in ("ok", "drifted"):
        return False
    new, nmask = parse_hex(patch["new"])
    if any(m == 0 for m in nmask):
        raise SpecError(f"{patch['id']}: new 不允许通配")
    if len(new) != res["size"]:
        raise SpecError(f"{patch['id']}: new 长度 {len(new)} != old 长度 {res['size']}")
    off = res["hits"][0]
    data[off:off + len(new)] = new
    return True


def load_spec(path):
    with open(path, "r", encoding="utf-8") as f:
        spec = json.load(f)
    if "patches" not in spec or not isinstance(spec["patches"], list):
        raise SpecError("spec 需要 patches 数组")
    for p in spec["patches"]:
        for key in ("id", "old", "new"):
            if key not in p:
                raise SpecError(f"patch 缺字段 {key}: {p}")
    return spec


def render(results, target):
    width = max([len(r["id"]) for r in results] + [8])
    lines = [f"target {target}"]
    worst = 0
    for r in results:
        loc = "-"
        if r["hits"]:
            loc = f"0x{r['hits'][0]:x}"
        extra = ""
        if r["status"] == "drifted":
            extra = f"  (delta {r['delta']:+#x})"
        elif r["status"] == "ambiguous":
            extra = f"  ({len(r['hits'])} hits @ " + ", ".join(f"0x{h:x}" for h in r["hits"]) + ")"
        elif r["status"] == "lost":
            extra = "  (no match)"
        lines.append(f"  {r['status']:<9} {r['id']:<{width}} {loc}{extra}")
        worst = max(worst, {"ok": 0, "found": 0, "drifted": 0,
                            "ambiguous": 1, "lost": 2}[r["status"]])
    return "\n".join(lines), worst


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bytepin", description="patch table as executable spec")
    ap.add_argument("spec", help="补丁表 JSON")
    ap.add_argument("--target", required=True, help="待检查的文件")
    ap.add_argument("--json", action="store_true", help="输出 JSON 报告")
    ap.add_argument("--apply", metavar="OUT", help="把可定位的补丁写入 OUT")
    ap.add_argument("--allow-ambiguous", action="store_true", help="有歧义也算通过")
    args = ap.parse_args(argv)

    try:
        spec = load_spec(args.spec)
        data = bytearray(open(args.target, "rb").read())
    except (OSError, SpecError) as e:
        print(f"bytepin: {e}", file=sys.stderr)
        return 2

    results = [check_one(p, data) for p in spec["patches"]]
    text, worst = render(results, os.path.basename(args.target))

    applied = []
    if args.apply:
        out = bytearray(data)
        for patch, res in zip(spec["patches"], results):
            if apply_one(out, patch, res):
                applied.append(res["id"])
        with open(args.apply, "wb") as f:
            f.write(out)

    if args.json:
        print(json.dumps({"target": args.target, "results": results, "applied": applied},
                         ensure_ascii=False, indent=2))
    else:
        print(text)
        if applied:
            print(f"applied {len(applied)} patch(es) -> {args.apply}: {', '.join(applied)}")
        else:
            print(f"applied: none (--apply 未给或无可定位补丁)")

    if worst >= 2:
        return 1
    if worst == 1 and not args.allow_ambiguous:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
