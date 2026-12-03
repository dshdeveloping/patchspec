#!/usr/bin/env python3
"""patcheck.report — 把 patchspec 的判定翻译成 CI 消费得下的格式。

这里只做「翻译」，不改判定。五种出口：
  text    人类可读（默认）
  json    完整原始报告
  junit   Jenkins / GitLab / pytest 通用
  github  GitHub Actions ::error/::warning/::notice 注解
  sarif   GitHub code scanning / 其他 SAST 面板
"""
from __future__ import annotations

import json

_SEV = {"ok": "note", "applied": "note", "drifted": "warning",
        "ambiguous": "warning", "lost": "error"}

_LEVEL = {"ok": "note", "applied": "note", "drifted": "warning",
          "ambiguous": "warning", "lost": "error"}


def _off(r):
    return f"0x{r['offset']:x}" if r.get("offset") is not None else "-"


def annotate_rva(rep: dict, engine, data: bytes) -> dict:
    """目标若是 PE，给每条补丁补上 rva，让 Windows 用户在 CI 报告里直接看到 RVA。

    为什么必须补：Windows 上反汇编器（IDA / x64dbg / Cheat Engine）显示的都是 RVA 或 VA，
    补丁落地要的是文件偏移。只在报告里给偏移，用户还得回去查节表——坐标系问题没被解决。

    spec 里写了 rva 时内核已经给出 patches[i].rva，这里不重复算；
    写的是 expect（文件偏移）时，才用节表反算一次，方便用户在新版本里对照反汇编器。

    这是坐标换算，不是判定：不改 status、不改 exit_code、不改 counts。
    """
    if any(r.get("rva") is not None for r in rep.get("patches", [])):
        return rep
    try:
        secs = engine.pe_sections(data)
    except Exception:
        return rep
    if not secs:
        return rep
    for r in rep.get("patches", []):
        for key, out_key in (("offset", "rva"), ("nearest", "nearest_rva")):
            v = r.get(key)
            if v is not None:
                try:
                    r[out_key] = engine.file_to_rva(secs, v)
                except Exception:
                    pass
    return rep


def _rva_note(r: dict) -> str:
    rva = r.get("rva")
    if rva is None:
        return ""
    return f" (rva 0x{rva:x})"


def text(rep: dict, spec_name: str, strict_drift: bool = False) -> str:
    w = max([len(p["id"]) for p in rep["patches"]] + [8])
    head = f"spec {spec_name}  target sha256 {rep['target_sha256'][:16]}"
    if not rep["hash_ok"]:
        head += f"  [!] 与期望版本不符 want {(rep.get('target_sha256_expected') or '')[:16]}"
    lines = [head]
    for r in rep["patches"]:
        st = r["status"]
        extra = ""
        if st == "drifted":
            extra = f"  delta {r.get('delta', 0):+d}"
            if strict_drift:
                extra += "  (strict: 判失败)"
        elif st == "ambiguous":
            extra = f"  {len(r.get('hits', []))} hits"
            if r.get("nearest") is not None:
                extra += f" nearest {_off({'offset': r['nearest']})}"
        elif st == "applied":
            extra = f"  {_off(r)}"
        notes = f"  # {r['reason']}" if r.get("reason") else ""
        lines.append(f"  {st:<9} {r['id']:<{w}} {_off(r)}{_rva_note(r)}{extra}{notes}")
    c = rep["counts"]
    parts = [f"{k}={c[k]}" for k in ("ok", "drifted", "ambiguous", "applied", "lost") if c.get(k)]
    # 这里打印的是「真实进程退出码」，由 cli 传入；不再打印内核的码，避免与 rc 不一致
    lines.append("summary " + (" ".join(parts) or "empty"))
    return "\n".join(lines)


def github(rep: dict) -> str:
    out = []
    if not rep["hash_ok"]:
        out.append("::warning title=patcheck::目标 sha256 与 spec 期望不符"
                   f"（got {rep['target_sha256'][:16]}）")
    for r in rep["patches"]:
        title = r["id"]
        msg = f"{r['id']}: {r['status']} @ {_off(r)}" + (f" — {r['reason']}" if r.get("reason") else "")
        lvl = _SEV.get(r["status"], "error")
        out.append(f"::{lvl} title=patcheck::{msg}")
    return "\n".join(out)


def junit(rep: dict, suite: str, rc: int) -> str:
    """唯一规则：XML 的失败集合必须与进程退出码一致，不许说两套话。

    曾经这里按「drifted 是重定位的交付物」不记失败，但进程 rc 是 1 ——
    结果是 CI 只看 XML 时全绿，用户却拿到非 0 退出码，两边互相骗。
    现在失败集合由 rc 决定：
      rc=0 → 全部通过（applied 记 skipped）
      rc=1/2 → drifted / ambiguous / lost 全部记 failure
      rc=3 → 版本门：每条补丁都记 failure，因为测的根本不是那个版本
    """
    from xml.sax.saxutils import escape, quoteattr

    cases, fails, skips = [], 0, 0
    for r in rep["patches"]:
        st = r["status"]
        detail = (f"{st} @ {_off(r)}" + _rva_note(r)
                  + (f" {r['reason']}" if r.get("reason") else ""))
        if st == "drifted":
            detail += f" delta {r.get('delta', 0):+d}"

        if rc == 3:
            fails += 1
            cases.append(f"  <testcase classname={quoteattr(suite)} name={quoteattr(r['id'])}>"
                         f"<failure message={quoteattr('version-gate: 目标版本不符')}>"
                         f"{escape(detail)}</failure></testcase>")
            continue

        if st == "ok":
            cases.append(f"  <testcase classname={quoteattr(suite)} name={quoteattr(r['id'])}>"
                         f"<system-out>{escape(detail)}</system-out></testcase>")
        elif st == "drifted":
            if rc == 0:
                cases.append(f"  <testcase classname={quoteattr(suite)} name={quoteattr(r['id'])}>"
                             f"<system-out>{escape(detail)}</system-out></testcase>")
            else:
                fails += 1
                cases.append(f"  <testcase classname={quoteattr(suite)} name={quoteattr(r['id'])}>"
                             f"<failure message={quoteattr('drifted: 需 relocate 回写偏移')}>"
                             f"{escape(detail)}</failure></testcase>")
        elif st == "applied":
            skips += 1
            cases.append(f"  <testcase classname={quoteattr(suite)} name={quoteattr(r['id'])}>"
                         f"<skipped message={quoteattr('applied: 已打过')}/></testcase>")
        else:
            fails += 1
            cases.append(f"  <testcase classname={quoteattr(suite)} name={quoteattr(r['id'])}>"
                         f"<failure message={quoteattr(st)}>{escape(detail)}</failure></testcase>")
    total = len(rep["patches"])
    return "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites><testsuite name={quoteattr(suite)} tests="{total}" failures="{fails}" '
        f'errors="0" skipped="{skips}">'] + cases + ["</testsuite>", "</testsuites>"])


def sarif(rep: dict, spec_name: str, spec_uri: str, target_uri: str) -> str:
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "patcheck", "version": "0.3.0",
                "informationUri": "https://github.com/example/patcheck",
                "rules": [
                    {"id": "patch/lost", "name": "PatchLost",
                     "shortDescription": {"text": "补丁原字节消失，必须重做"},
                     "help": {"text": "在新版本里重新定位代码，更新 spec 的 old/上下文。"}},
                    {"id": "patch/ambiguous", "name": "PatchAmbiguous",
                     "shortDescription": {"text": "多处命中，拒绝自动定位"},
                     "help": {"text": "给 old 加通配以外的确定字节，或补 before/after 上下文。"}},
                    {"id": "patch/drifted", "name": "PatchDrifted",
                     "shortDescription": {"text": "字节仍在但偏移变了"},
                     "help": {"text": "跑 patcheck relocate --write 回写 expect。"}},
                ]}},
            "results": [{
                "ruleId": f"patch/{r['status']}",
                "level": _LEVEL.get(r["status"], "error"),
                "message": {"text": f"{r['id']}: {r['status']} @ {_off(r)}{_rva_note(r)}"
                                   + (f" — {r['reason']}" if r.get("reason") else "")},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": spec_uri},
                    "region": {"startLine": _line_of(spec_uri, r["id"])}}}],
                "properties": {"patchId": r["id"], "target": target_uri,
                               "offset": r.get("offset"), "delta": r.get("delta"),
                               "rva": r.get("rva")},
            } for r in rep["patches"] if r["status"] in ("drifted", "ambiguous", "lost")],
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)


_LINE_CACHE: dict[str, dict] = {}


def _line_of(spec_uri: str, patch_id: str) -> int:
    """把 patch id 映射到 spec 文件里的行号，让 SARIF 能精确标行。"""
    if spec_uri not in _LINE_CACHE:
        try:
            with open(spec_uri, encoding="utf-8") as f:
                cache = {}
                for i, line in enumerate(f, 1):
                    key = f'"{patch_id}"'
                    if '"id"' in line and patch_id in line:
                        cache.setdefault(patch_id, i)
                _LINE_CACHE[spec_uri] = cache
        except OSError:
            return 1
    return _LINE_CACHE.get(spec_uri, {}).get(patch_id, 1)
