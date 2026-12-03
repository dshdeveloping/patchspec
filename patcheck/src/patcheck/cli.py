#!/usr/bin/env python3
"""patcheck CLI — CI 出口层。

判定 100% 来自 patchspec；这里只提供 patchspec 没有的东西：
  * 四种 CI 出口：junit / github 注解 / sarif / json
  * relocate：把 drifted 的新偏移自动回写 spec（SDK 升级后的例行操作）
  * lint：spec 静态检查（不需要目标也能跑，拦在提交前）
  * 分级放行：--max-severity，允许「漂移可以过、丢失必须拦」
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import engine, report


def _severity_of(dup: dict) -> int:
    return {"ok": 0, "applied": 0, "drifted": 1, "ambiguous": 2, "lost": 3}.get(dup, 3)


def cmd_check(a) -> int:
    try:
        eng = engine.load_patchspec(a.patchspec)
        sp = engine.Spec(a.spec, eng, a.target)
        tpath, data = sp.read_target()
    except Exception as e:
        print(f"patcheck: {e}", file=sys.stderr)
        return 5

    rep = sp.check(data, ignore_hash=a.ignore_hash)
    # 坐标换算：PE 目标补上 rva，让 Windows 用户在 CI 报告里直接看到反汇编器上的地址。
    # 只标注，不动判定。
    report.annotate_rva(rep, eng, data)
    rc = engine.resolve_exit(rep, strict_drift=a.strict_drift,
                             max_severity=a.max_severity)

    if a.json:
        rep["rc"] = rc
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(report.text(rep, sp.name, strict_drift=a.strict_drift))
        # 打印的退出码必须等于真实进程 rc（P0：曾经打印 3、实际 4）
        tail = f"  summary {engine.describe_counts(rep)}  exit {rc}"
        if rc == 3:
            tail = ("  ! 版本门：目标 sha256 与 spec 不符，请确认测的是对的版本"
                    + tail)
            print(tail, file=sys.stderr)
        else:
            print(tail)
    # 报告路径的父目录不存在时，create 一次；不能静默跳过——
    # 静默不写报告会让 CI 的下一步读到旧文件或直接崩，而这一层存在的意义就是不让失败被吞。
    for attr, render in (("junit", lambda: report.junit(rep, sp.name, rc)),
                         ("sarif", lambda: report.sarif(rep, sp.name, str(sp.path), str(tpath)))):
        dest = getattr(a, attr)
        if not dest:
            continue
        out_path = Path(dest)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        body = render()
        out_path.write_text(body, encoding="utf-8")
        if not out_path.is_file() or out_path.stat().st_size == 0:
            print(f"patchspec-ci: {attr} 报告没写成功: {dest}", file=sys.stderr)
            return 2
        print(f"{attr:<6} -> {dest}  ({out_path.stat().st_size} 字节)")
    if a.github:
        gh = report.github(rep)
        if gh:
            print(gh)

    for r in rep["patches"]:
        if r["status"] in ("lost", "ambiguous"):
            print(f"  ! {r['id']} [{r['status']}] {r.get('reason', '')}", file=sys.stderr)
            if r["status"] == "lost":
                print("    下一步：在新版本里重新定位这处代码 -> 改 spec 的 old/上下文 "
                      "-> patcheck lint spec.json", file=sys.stderr)

    return rc


def cmd_relocate(a) -> int:
    try:
        eng = engine.load_patchspec(a.patchspec)
        sp = engine.Spec(a.spec, eng, a.target)
        _, data = sp.read_target()
    except Exception as e:
        print(f"patcheck: {e}", file=sys.stderr)
        return 5

    rep = sp.check(data, ignore_hash=True)
    changes = []
    for r in rep["patches"]:
        if r["status"] == "drifted" and r.get("offset") is not None:
            old = r.get("expect")
            changes.append((r["id"], old, r["offset"], "drifted"))
        elif r["status"] == "ambiguous" and r.get("nearest") is not None:
            changes.append((r["id"], r.get("expect"), r["nearest"], "ambiguous-需人工"))

    if not changes:
        print("没有需要回写的偏移（全部 ok / 或无可定位项）")
        return 0
    for pid, old, new, why in changes:
        o = "-" if old is None else f"0x{old:x}"
        print(f"  {pid}: {o} -> 0x{new:x}  [{why}]")

    writable = [c for c in changes if c[3] == "drifted"]
    if a.write and writable:
        want = (sp.raw.get("target") or {})
        if isinstance(want, dict) and want.get("sha256"):
            # 偏移回写必然是新版本，旧哈希已经无意义，清空避免下次误报
            want["sha256"] = ""
            print("  已清空 target.sha256（回写偏移意味着换了版本）")
        by_id = {p["id"]: p for p in sp.patches()}
        for pid, _old, new, _why in writable:
            if "expect" in by_id[pid] or True:
                by_id[pid]["expect"] = new
        sp.write_back(sp.raw)
        print(f"已回写 {sp.path}（{len(writable)} 处）")
    elif a.write:
        print("没有可自动回写的 drifted 项（ambiguous 必须人工改 spec）")
    else:
        print("（加 --write 才落盘）")
    return 0


def _lint_issues(sp, size=None):
    out = []
    seen_ranges = []
    for p in sp.patches():
        pid = p.get("id", "?")
        try:
            old, omask = sp.engine.parse_pattern(p["old"])
            new, nmask = sp.engine.parse_pattern(p["new"])
        except Exception as e:
            out.append(("error", "bad-hex", pid, f"模式解析失败: {e}"))
            continue
        if len(old) != len(new):
            out.append(("error", "len-mismatch", pid,
                        f"old {len(old)}B != new {len(new)}B（原地改字节必须等长）"))
        if any(m == 0 for m in nmask):
            out.append(("error", "wild-new", pid, "new 里有通配：写出确定的字节"))
        if len(old) == len(new) and old == new and list(omask) == list(nmask):
            # 恒定等补丁：既不定位也不改动，纯属台账噪音（曾有一条 sum-loop 就是这么混进来的）
            out.append(("error", "noop", pid,
                        "old 与 new 完全相同且掩码一致：这条补丁什么都不做，删掉"))
        solid = sum(1 for m in omask if m)
        if solid < 3:
            out.append(("warn", "weak-signature", pid,
                        f"确定字节仅 {solid}B，多命中风险高（ambiguous）"))
        if len(old) > 64:
            out.append(("warn", "too-long", pid, f"模式 {len(old)}B 过长，升级后易整条失配"))
        if not p.get("note") and not p.get("desc"):
            out.append(("info", "no-note", pid, "缺 note/desc：写清这处在做什么"))
        exp = p.get("expect")
        if exp is None:
            out.append(("warn", "no-expect", pid, "没写 expect：无法判定 drifted"))
        elif size is not None:
            if exp + len(old) > size:
                out.append(("error", "oob", pid,
                            f"expect 0x{exp:x}+{len(old)} 超出文件 0x{size:x}"))
        if isinstance(exp, int):
            seen_ranges.append((exp, exp + len(old), pid))
    seen_ranges.sort()
    for (lo1, hi1, a1), (lo2, _hi2, b2) in zip(seen_ranges, seen_ranges[1:]):
        if lo2 < hi1:
            out.append(("error", "overlap", b2,
                        f"与 {a1} 的写入区间重叠：两条补丁改同一段字节"))
    return out


def cmd_lint(a) -> int:
    try:
        eng = engine.load_patchspec(a.patchspec)
        sp = engine.Spec(a.spec, eng, a.target)
    except Exception as e:
        print(f"patcheck: {e}", file=sys.stderr)
        return 5
    size = None
    if a.target or not a.no_target:
        try:
            _, data = sp.read_target()
            size = len(data)
        except Exception:
            # 目标缺失/不可读不是 lint 的失败：静态检查照样能跑
            size = None
    issues = _lint_issues(sp, size)
    if a.json:
        print(json.dumps([{"level": l, "code": c, "id": i, "msg": m}
                          for l, c, i, m in issues], ensure_ascii=False, indent=2))
    elif not issues:
        print("lint 干净")
    else:
        for l, c, pid, m in issues:
            tag = {"error": "E", "warn": "W", "info": "i"}[l]
            print(f"  {tag} [{c}] {pid}: {m}")
    return 1 if any(l == "error" for l, _, _, _ in issues) else 0


def cmd_apply(a) -> int:
    try:
        eng = engine.load_patchspec(a.patchspec)
        sp = engine.Spec(a.spec, eng, a.target)
        tpath, data = sp.read_target()
    except Exception as e:
        print(f"patcheck: {e}", file=sys.stderr)
        return 5
    out, applied, skipped, _ = sp.apply(data, allow_drift=not a.strict)
    if a.in_place:
        backup = tpath.with_suffix(tpath.suffix + ".bak")
        backup.write_bytes(data)
        tpath.write_bytes(out)
        print(f"in-place {tpath}（备份 {backup}）")
        dest = tpath
    elif a.out:
        Path(a.out).write_bytes(out)
        print(f"写出 {a.out}")
        dest = Path(a.out)
    else:
        print("apply 需要 --out FILE 或 --in-place", file=sys.stderr)
        return 5
    print("applied: " + (", ".join(applied) or "无"))
    for pid, why in skipped:
        print(f"  skip {pid}: {why}")
    post = sp.check(dest.read_bytes(), ignore_hash=True)
    bad = [r for r in post["patches"] if r["status"] not in ("applied", "ok")]
    print("回读: " + ("全部就位" if not bad else
                      ", ".join(f"{r['id']}={r['status']}" for r in bad)))
    return 0 if applied and not skipped else (1 if applied else 2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="patcheck",
                                 description="补丁表的 CI 出口层（判定来自 patchspec）")
    ap.add_argument("--patchspec", default="", help="patchspec.py 路径（默认自动查找）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="判定目标上的每条补丁")
    c.add_argument("spec")
    c.add_argument("--target", default="")
    c.add_argument("--json", action="store_true")
    c.add_argument("--junit", default="")
    c.add_argument("--sarif", default="")
    c.add_argument("--github", action="store_true")
    c.add_argument("--strict-drift", action="store_true")
    c.add_argument("--max-severity", type=int, default=None,
                   help="0..3；超过即失败（例如 1 = 允许 drifted，拦 ambiguous/lost）")
    c.add_argument("--ignore-hash", action="store_true")
    c.set_defaults(func=cmd_check)

    r = sub.add_parser("relocate", help="回写 drifted 的新偏移到 spec")
    r.add_argument("spec")
    r.add_argument("--target", default="")
    r.add_argument("--write", action="store_true")
    r.set_defaults(func=cmd_relocate)

    li = sub.add_parser("lint", help="spec 静态检查")
    li.add_argument("spec")
    li.add_argument("--target", default="")
    li.add_argument("--no-target", action="store_true")
    li.add_argument("--json", action="store_true")
    li.set_defaults(func=cmd_lint)

    p = sub.add_parser("apply", help="按 spec 打补丁")
    p.add_argument("spec")
    p.add_argument("--target", default="")
    p.add_argument("--out", default="")
    p.add_argument("--in-place", action="store_true")
    p.add_argument("--strict", action="store_true", help="drifted 也不打")
    p.set_defaults(func=cmd_apply)

    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
