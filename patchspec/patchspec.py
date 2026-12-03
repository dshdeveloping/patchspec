#!/usr/bin/env python3
"""patchspec v0.2 — 把补丁表当可执行规范跑。

一条补丁 = 一段可带通配的旧字节(old) + 等长新字节(new) + 可选上下文(before/after)
+ 可选期望偏移(expect)。目标一升级就重新定位，输出：

  ok         命中唯一，且与 expect 一致（无 expect 时即为 found）
  drifted    命中唯一，但偏移变了，附 delta
  ambiguous  命中多处，不猜，拒绝应用
  lost       旧字节消失（函数重写/内联/删除），补丁要重做
  applied    旧字节不在、新字节在，说明目标已经是打过补丁的状态

退出码：0 全 ok/applied，1 drifted/ambiguous，2 lost，3 目标 sha256 与 spec 不符。
依赖：仅 Python 3.8+ 标准库。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

OK, DRIFTED, AMBIGUOUS, LOST, APPLIED = "ok", "drifted", "ambiguous", "lost", "applied"
EXIT = {OK: 0, APPLIED: 0, DRIFTED: 1, AMBIGUOUS: 1, LOST: 2}
WILD = {"?", "??"}


class SpecError(Exception):
    pass


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_pattern(text, what="pattern") -> tuple[bytes, bytes]:
    """'0f 85 ?? ?? ?? ??' -> (bytes, mask)；mask 非零处必须匹配。"""
    toks = str(text).replace(",", " ").split()
    out, mask = bytearray(), bytearray()
    for t in toks:
        if t in WILD:
            out.append(0)
            mask.append(0)
            continue
        if len(t) % 2:
            raise SpecError("%s 里有奇数长度十六进制: %r" % (what, t))
        for i in range(0, len(t), 2):
            try:
                out.append(int(t[i:i + 2], 16))
            except ValueError:
                raise SpecError("%s 里有非法字节: %r" % (what, t[i:i + 2]))
            mask.append(0xFF)
    if not out:
        raise SpecError("%s 为空" % what)
    return bytes(out), bytes(mask)


def _ctx_ok(data: bytes, off: int, n: int, before, after) -> bool:
    if before is not None:
        if off < len(before) or data[off - len(before):off] != before:
            return False
    if after is not None:
        end = off + n
        if data[end:end + len(after)] != after:
            return False
    return True


def find_hits(data: bytes, pattern: bytes, mask: bytes, before=None, after=None) -> list[int]:
    """通配感知的全量扫描：以首个非通配字节为锚逐步 find。"""
    n = len(pattern)
    if len(data) < n:
        return []
    lead = next((k for k, m in enumerate(mask) if m), None)
    if lead is None:  # 全通配，无法定位
        return []
    hits, pos = [], data.find(bytes([pattern[lead]]))
    while pos != -1:
        base = pos - lead
        if 0 <= base <= len(data) - n:
            if all(not mask[k] or data[base + k] == pattern[k] for k in range(n)):
                if _ctx_ok(data, base, n, before, after):
                    hits.append(base)
        pos = data.find(bytes([pattern[lead]]), pos + 1)
    return hits


def normalize_patch(p: dict) -> dict:
    """兼容两套写法：old/new/expect 与 orig/patched/offset_hint/context。"""
    q = dict(p)
    q["old"] = p.get("old") or p.get("orig")
    q["new"] = p.get("new") or p.get("patched")
    if not q["old"] or not q["new"]:
        raise SpecError("patch %r 缺 old/new" % p.get("id"))
    if "expect" not in q and "offset_hint" in p:
        q["expect"] = p["offset_hint"]
    if q.get("rva") is not None:
        try:
            q["_rva"] = int(str(q["rva"]), 0)
        except ValueError:
            raise SpecError("patch %r: rva 不是整数: %r" % (p.get("id"), q["rva"]))
    ctx = p.get("context") or {}
    if q.get("before") is None:
        q["before"] = ctx.get("pre")
    if q.get("after") is None:
        q["after"] = ctx.get("post")

    old, omask = parse_pattern(q["old"], "%s.old" % q.get("id"))
    new, nmask = parse_pattern(q["new"], "%s.new" % q.get("id"))
    if any(m == 0 for m in nmask):
        raise SpecError("patch %s: new 不允许通配" % q.get("id"))
    if len(old) != len(new):
        # 二进制原地改字节：长度变化会让后续偏移整体位移，v0.2 不支持
        raise SpecError("patch %s: old/new 长度必须一致（%d != %d）"
                        % (q.get("id"), len(old), len(new)))
    q["_old"], q["_omask"], q["_new"] = old, omask, new
    q["_before"] = parse_pattern(q["before"], "%s.before" % q.get("id"))[0] if q.get("before") else None
    q["_after"] = parse_pattern(q["after"], "%s.after" % q.get("id"))[0] if q.get("after") else None
    return q


# ---------- PE：RVA 与文件偏移是两套坐标，抄错在报告里看不出来 ----------
def pe_sections(data: bytes):
    """返回 [(va, vsize, rawptr, rawsize)]；不是 PE 返回 None。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    import struct
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        optsz = struct.unpack_from("<H", data, pe + 20)[0]
        base = pe + 24 + optsz
        out = []
        for i in range(nsec):
            o = base + i * 40
            if o + 40 > len(data):
                break
            vsz, va, rsz, ptr = struct.unpack_from("<IIII", data, o + 8)
            out.append((va, vsz, ptr, rsz))
        return out or None
    except struct.error:
        return None


def rva_to_file(data: bytes, secs, rva: int):
    """把 RVA 换算成文件偏移；落不进任何节就返回 None。"""
    for va, vsz, ptr, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            off = ptr + (rva - va)
            return off if off < len(data) else None
    return None


def file_to_rva(secs, off: int):
    for va, vsz, ptr, rsz in secs:
        if ptr and ptr <= off < ptr + rsz:
            return va + (off - ptr)
    return None


def check_patch(data: bytes, patch: dict) -> dict:
    p = normalize_patch(patch)
    expect = p.get("expect")
    hits = find_hits(data, p["_old"], p["_omask"], p["_before"], p["_after"])
    e = {"id": p["id"], "expect": expect, "size": len(p["_old"]), "hits": hits}

    if len(hits) == 1:
        off = hits[0]
        e["offset"] = off
        if expect is None or off == expect:
            e["status"] = OK
        else:
            e["status"] = DRIFTED
            e["delta"] = off - expect
    elif len(hits) > 1:
        e["status"] = AMBIGUOUS
        e["reason"] = "%d 处命中，需收紧 old/上下文" % len(hits)
        if expect is not None:
            near = min(hits, key=lambda x: abs(x - expect))
            e["nearest"] = near
            e["delta"] = near - expect
            if expect in hits:
                e["reason"] += "（expect 在其中，仍要求人工确认）"
    else:
        # 旧字节不在：看看是不是已经打过补丁
        nh = find_hits(data, p["_new"], p["_omask"], p["_before"], p["_after"])
        if nh:
            e["status"] = APPLIED
            e["offset"] = nh[0]
            e["reason"] = "新字节已就位" + ("" if len(nh) == 1 else "（%d 处）" % len(nh))
        else:
            e["status"] = LOST
            e["reason"] = "old 字节不存在（函数被重写/内联/删除？需重新定位）"
            # 诊断，不是修复：objdump 给的是指令字，写进 spec 要小端写成文件字节。
            # 抄错字节序的后果和「签名真失效」在报告里长得一模一样，这里把两者分开。
            rev, rmask = p["_old"][::-1], p["_omask"][::-1]
            if rev != p["_old"]:
                rh = find_hits(data, rev, rmask, p["_before"], p["_after"])
                if rh:
                    shown = ", ".join("0x%x" % h for h in rh[:4])
                    if len(rh) > 4:
                        shown += " …"
                    e["suspicion"] = {
                        "kind": "byte-order",
                        "reversed_hex": rev.hex(),
                        "reversed_hits": rh,
                        "msg": "疑似字节序反了：old 反转后（%s）在 %s 命中 %d 处。"
                               "仅提示，不会自动改 spec 或目标文件。" % (rev.hex(), shown, len(rh)),
                    }
                    e["reason"] = ("old 字节不存在，但**反转后命中 %d 处**——先检查是不是字节序写反了"
                                   % len(rh))

    # PE：RVA 与文件偏移是两套坐标。抄错之后 delta 会是个巨大的数，看着像"漂移"，
    # 其实是坐标系错了——这种错在报告里和真漂移长得一模一样。
    if e["status"] in (DRIFTED, LOST) and p.get("expect") is not None:
        secs = pe_sections(data)
        if secs:
            exp, hit = p["expect"], e.get("offset")
            if hit is not None and rva_to_file(data, secs, exp) == hit:
                e["suspicion"] = {
                    "kind": "rva-vs-file-offset",
                    "rva": exp, "file_offset": hit,
                    "msg": "expect 写的是 RVA（虚拟地址），不是文件偏移；"
                           "该 RVA 换算成文件偏移正好是 0x%x。改 spec 的 expect 即可。" % hit,
                }
                e["reason"] = ("命中位置与 expect 对不上，但把 expect 当 RVA 换算后正好吻合"
                               "——expect 应该写文件偏移 0x%x" % hit)
            elif hit is None:
                in_va = any(va <= exp < va + max(vsz, rsz) for va, vsz, ptr, rsz in secs)
                if in_va and file_to_rva(secs, exp) is None:
                    e["suspicion"] = {
                        "kind": "expect-looks-like-rva",
                        "rva": exp,
                        "msg": "expect=0x%x 落在某个节的虚拟地址区间内，却不在任何节的文件偏移区间内；"
                               "PE 上常见于从反汇编器抄了 RVA。请确认 spec 要的是文件偏移。" % exp,
                    }
    return e


def target_meta(spec: dict) -> dict:
    """target 既可以是对象，也可以是 bytepin 风格的裸字符串（只当路径用）。"""
    t = spec.get("target")
    return t if isinstance(t, dict) else {}


def resolve_rva(spec: dict, data: bytes) -> list:
    """把 spec 里的 rva 换算成文件偏移。

    PE 的 RVA 与文件偏移差着一张节表，让人手算就是等着出错，所以 spec 可以直接写
    rva。非 PE 目标上写 rva 必须报错——静默当成偏移用会打歪，而且报告里看不出来。
    """
    secs = None
    parsed = False
    out = []
    for p in spec["patches"]:
        if p.get("rva") is None:
            out.append(p)
            continue
        rva = int(str(p["rva"]), 0) if not isinstance(p["rva"], int) else p["rva"]
        if not parsed:
            secs, parsed = pe_sections(data), True
            if secs is None:
                raise SpecError(
                    "patch %s 用了 rva 字段，但目标不是 PE 文件（没有 PE 头）；"
                    "非 PE 目标请直接写 expect（文件偏移）" % p.get("id"))
        off = rva_to_file(data, secs, rva)
        if off is None:
            raise SpecError("patch %s 的 rva=0x%x 不落在任何节里，检查一下是不是抄错了"
                            % (p.get("id"), rva))
        q = dict(p)
        q["expect"] = off          # 之后的判定全部走文件偏移
        q["_rva"] = rva
        out.append(q)
    return out


def run_check(spec: dict, data: bytes, ignore_hash: bool = False) -> dict:
    want = target_meta(spec).get("sha256") or spec.get("target_sha256")
    got = sha256(data)
    hash_ok = True if (ignore_hash or not want) else (want == got)
    resolved = resolve_rva(spec, data)
    results = [check_patch(data, p) for p in resolved]
    for r, p in zip(results, resolved):
        if p.get("_rva") is not None:
            r["rva"] = p["_rva"]
            r["file_offset"] = p["expect"]
    counts = {s: sum(1 for r in results if r["status"] == s)
              for s in (OK, DRIFTED, AMBIGUOUS, APPLIED, LOST)}
    rep = {"spec": spec.get("name"), "target_sha256": got,
           "target_sha256_expected": want, "hash_ok": hash_ok,
           "counts": counts, "patches": results}
    # 版本门只决定一个额外的退出码，不吞掉判定：这两个字段让调用方自己选信哪个
    rep["gate_hit"] = not hash_ok
    rep["patch_exit_code"] = EXIT.get(worst_status(rep), 0)
    return rep


def worst_status(rep: dict) -> str:
    for s in (LOST, AMBIGUOUS, DRIFTED, OK, APPLIED):
        if rep["counts"].get(s):
            return s
    return OK


def exit_code(rep: dict) -> int:
    if not rep["hash_ok"]:
        return 3
    return EXIT.get(worst_status(rep), 0)


def patch_exit_code(rep: dict) -> int:
    """「没有版本门的话」会返回什么码。版本门把 rc 压成一个 3，
    CI 就分不清「只是版本不符」和「补丁全丢」；这个值把信号还回来。"""
    return EXIT.get(worst_status(rep), 0)


GATE = 3


def lint_spec(spec: dict) -> list:
    """静态检查 spec 本身的问题，不碰目标文件。

    返回 [{level, patch, msg}]，level ∈ {"error", "warn"}。
    规则来源都是踩过的坑，不是想象出来的：
      - no-op：old 与 new 完全相同 → 打上去零字节变化，等于假绿（原 sum-loop 那条）
      - short：签名 < 4 字节且无 before/after → 真实 so 里必然多命中，判定退化成 ambiguous
    """
    out = []
    for p in spec.get("patches", []):
        pid = p.get("id")
        try:
            q = normalize_patch(p)
        except SpecError as e:
            out.append({"level": "error", "patch": pid, "msg": str(e)})
            continue
        if q["_old"] == q["_new"] and all(b == 0xFF for b in q["_omask"]):
            out.append({"level": "error", "patch": pid,
                        "msg": "old 与 new 完全相同，补丁是空操作（打上去零字节变化）"})
        if len(q["_old"]) < 4 and not (q.get("_before") or q.get("_after")):
            out.append({"level": "warn", "patch": pid,
                        "msg": "签名只有 %d 字节且无 before/after 上下文，真实二进制里极易多命中"
                               % len(q["_old"])})
        # 字节序笔误：objdump 给指令字，写进 spec 要小端。old 恰好是 new 的字节反转，
        # 几乎只可能是抄错端序——这种 spec 打上去等于把正确的字节改错。
        if len(q["_old"]) > 1 and q["_old"] == q["_new"][::-1]:
            out.append({"level": "warn", "patch": pid,
                        "msg": "old 正好是 new 的字节反转，疑似把指令字直接抄进了 spec（应为小端序）"})
        if q.get("_before") and len(q["_before"]) < 2:
            out.append({"level": "warn", "patch": pid,
                        "msg": "before 上下文不足 2 字节，消歧作用有限"})
    ids = [p.get("id") for p in spec.get("patches", [])]
    dup = {i for i in ids if ids.count(i) > 1}
    for d in dup:
        out.append({"level": "error", "patch": d, "msg": "补丁 id 重复，报告中无法区分"})
    return out


def lint_errors(problems: list) -> list:
    return [p for p in problems if p["level"] == "error"]


def apply_spec(spec: dict, data: bytes, allow_drift: bool = True):
    rep = run_check(spec, data, ignore_hash=True)
    by_id = {p["id"]: p for p in spec["patches"]}
    out = bytearray(data)
    applied, skipped = [], []
    for r in rep["patches"]:
        if r["status"] == APPLIED:
            continue
        # drifted = 唯一命中但偏移变了，正是重定位要交付的结果；--strict 才拒绝
        locatable = r["status"] == OK or (allow_drift and r["status"] == DRIFTED)
        if not locatable:
            skipped.append((r["id"], r["status"]))
            continue
        p = normalize_patch(by_id[r["id"]])
        off, n = r["offset"], len(p["_new"])
        if len(out) < off + n:
            skipped.append((r["id"], "越界"))
            continue
        # 逐字节带掩码校验，防止被别的补丁改过
        if any(p["_omask"][k] and out[off + k] != p["_old"][k] for k in range(n)):
            skipped.append((r["id"], "字节已被其他补丁改动，冲突"))
            continue
        out[off:off + n] = p["_new"]
        applied.append(r["id"])
    return bytes(out), applied, skipped, rep


def load_spec(path: Path) -> dict:
    try:
        s = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise SpecError("spec 不是合法 JSON: %s" % e)
    if not s.get("patches"):
        raise SpecError("spec 里没有 patches")
    for p in s["patches"]:
        if "id" not in p:
            raise SpecError("patch 缺 id: %r" % p)
        normalize_patch(p)  # 提前校验，早失败
    return s


def resolve_target(spec: dict, spec_path: Path, cli_target: str) -> Path:
    if cli_target:
        return Path(cli_target)
    t = spec.get("target")
    tp = (t if isinstance(t, str) else target_meta(spec).get("path")) or spec.get("target_path")
    if not tp:
        raise SpecError("没有目标文件：给 --target 或在 spec 的 target.path 指定")
    p = Path(tp)
    return p if p.is_absolute() else Path(spec_path).parent / p


def render(rep: dict) -> str:
    tgt = rep["target_sha256"][:16]
    lines = ["spec: %s  target sha256: %s%s" % (
        rep["spec"], tgt,
        "" if rep["hash_ok"] else "  [!] 版本不符，期望 %s" % (rep["target_sha256_expected"] or "")[:16])]
    w = max([len(p["id"]) for p in rep["patches"]] + [8])
    for p in rep["patches"]:
        line = "  %-9s %-*s" % (p["status"], w, p["id"])
        if p.get("offset") is not None:
            line += " 0x%-8x" % p["offset"]
        else:
            line += " %-10s" % "-"
        if p.get("rva") is not None:
            line += "  rva 0x%x -> file 0x%x" % (p["rva"], p.get("file_offset") or 0)
        if p["status"] == DRIFTED:
            line += " delta %+d" % p["delta"]
        elif p["status"] == AMBIGUOUS:
            line += " %d hits @ %s" % (len(p["hits"]),
                                       ", ".join("0x%x" % h for h in p["hits"][:4]))
        elif p.get("reason"):
            line += " " + p["reason"]
        lines.append(line)
        if p.get("suspicion"):
            lines.append("      [?] " + p["suspicion"]["msg"])
    c = rep["counts"]
    lines.append("汇总: ok=%(ok)d drifted=%(drifted)d ambiguous=%(ambiguous)d "
                 "applied=%(applied)d lost=%(lost)d" % c)
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="patchspec", description="补丁表作为可执行规范")
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("lint", help="只检查 spec 本身，不读目标文件")
    lp.add_argument("spec")
    lp.add_argument("--json", action="store_true")
    for name in ("check", "apply"):
        s = sub.add_parser(name)
        s.add_argument("spec")
        s.add_argument("--target", default="")
        s.add_argument("--json", action="store_true")
        s.add_argument("--ignore-hash", action="store_true")
        if name == "apply":
            s.add_argument("--out", default="")
            s.add_argument("--in-place", action="store_true")
            s.add_argument("--strict", action="store_true",
                           help="drifted 只报不应用（默认按重定位结果应用）")
    a = ap.parse_args(argv)

    spec_path = Path(a.spec)
    try:
        spec = load_spec(spec_path)
        if not spec.get("name"):
            spec["name"] = spec_path.stem
        tgt = resolve_target(spec, spec_path, a.target) if a.cmd != "lint" else None
        data = tgt.read_bytes() if tgt else b""
    except (SpecError, OSError) as e:
        print("patchspec: %s" % e, file=sys.stderr)
        return 2

    if a.cmd == "lint":
        problems = lint_spec(spec)
        if not problems:
            print("lint: %s 干净（%d 条补丁）" % (spec["name"], len(spec["patches"])))
            return 0
        for q in problems:
            print("  %-5s %-24s %s" % (q["level"], q["patch"], q["msg"]))
        if a.json:
            print(json.dumps(problems, ensure_ascii=False, indent=2))
        return 2 if lint_errors(problems) else 1

    # check / apply 之前先过 lint：空操作补丁会打出「全绿但什么都没改」的假象
    problems = lint_spec(spec)
    errs = lint_errors(problems)
    if errs:
        for q in errs:
            print("patchspec: lint 拒绝 —— %s: %s" % (q["patch"], q["msg"]), file=sys.stderr)
        print("patchspec: 用 `patchspec lint %s` 看全部问题" % a.spec, file=sys.stderr)
        return 2

    if a.cmd == "check":
        try:
            rep = run_check(spec, data, a.ignore_hash)
        except SpecError as e:
            print("patchspec: %s" % e, file=sys.stderr)
            return 2
        print(json.dumps(rep, ensure_ascii=False, indent=2) if a.json else render(rep))
        rc = exit_code(rep)
        if rep["gate_hit"]:
            # rc=3 只说「版本不对」，不说补丁死活。升级时真正要看的是后面这行。
            print("\n[版本门] 目标 sha256 与 spec 不符，本进程退出码 3（不代表补丁状态）", file=sys.stderr)
            print("[版本门] 补丁判定分级: ok=%(ok)d drifted=%(drifted)d ambiguous=%(ambiguous)d "
                  "applied=%(applied)d lost=%(lost)d" % rep["counts"], file=sys.stderr)
            for p in rep["patches"]:
                where = ("0x%x" % p["offset"]) if p.get("offset") is not None else "-"
                print("[版本门]   %-9s %-24s %s" % (p["status"], p["id"], where), file=sys.stderr)
            print("[版本门] 若不计版本门，退出码应为 %d；要按补丁状态取码用 --ignore-hash"
                  % rep["patch_exit_code"], file=sys.stderr)
        return rc

    try:
        out, applied, skipped, rep = apply_spec(spec, data, allow_drift=not a.strict)
    except SpecError as e:
        print("patchspec: %s" % e, file=sys.stderr)
        return 2
    if a.in_place:
        if not applied:
            print("没有可应用的补丁，目标未改动")
            return 2
        bak = tgt.with_suffix(tgt.suffix + ".bak")
        bak.write_bytes(data)
        tgt.write_bytes(out)
        dest = tgt
        print("已写回 %s（备份 %s）" % (tgt, bak))
    else:
        if not a.out:
            print("patchspec: apply 需要 --out 或 --in-place", file=sys.stderr)
            return 2
        dest = Path(a.out)
        dest.write_bytes(out)
        print("已写出 %s" % dest)
    print("应用: %s" % (", ".join(applied) or "无"))
    if skipped:
        print("跳过: %s" % ", ".join("%s(%s)" % s for s in skipped))
    post = run_check(spec, dest.read_bytes(), ignore_hash=True)
    n_ok = post["counts"][APPLIED] + post["counts"][OK]
    print("回读校验: %d/%d 就位%s" % (
        n_ok, len(spec["patches"]),
        "" if n_ok == len(spec["patches"]) else "  " + render(post)))
    return 0 if applied and not skipped else (1 if applied else 2)


if __name__ == "__main__":
    sys.exit(main())
