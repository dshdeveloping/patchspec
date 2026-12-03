#!/usr/bin/env python3
"""patcheck.engine — 唯一的判定来源是 patchspec。

本模块**不做任何匹配**，只把 patchspec 的 run_check / apply_spec 包成可用对象。
这是 A 线的硬约束：判定语义只有一处实现，patchspec 改了这里自动跟随。
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


class EngineError(RuntimeError):
    pass


_CANDIDATES = [
    Path(__file__).resolve().parents[4] / "patchspec" / "patchspec.py",
    Path(__file__).resolve().parents[3] / "patchspec" / "patchspec.py",
    Path(__file__).resolve().parents[2] / "patchspec" / "patchspec.py",
]


def load_patchspec(explicit: str | None = None):
    """按候选路径加载 patchspec 模块；也可用 $PATCHSPEC 或 --patchspec 指定。"""
    if explicit:
        cand = [Path(explicit)]
        if not cand[0].exists():
            raise EngineError(f"--patchspec 指定的文件不存在: {explicit}")
    else:
        cand = [Path(p) for p in [_CANDIDATES[0], _CANDIDATES[1]] if Path(p).exists()] or _CANDIDATES
        cand = [p for p in cand if p.exists()] or _CANDIDATES
    tried = []
    for p in cand:
        tried.append(str(p))
        if not p.exists():
            continue
        spec = importlib.util.spec_from_file_location("patchspec_engine", p)
        if spec is None or spec.loader is None:
            continue
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as e:  # 引擎坏掉要立刻暴露，不能静默降级
            raise EngineError(f"加载 patchspec 失败 ({p}): {e}")
        for attr in ("run_check", "apply_spec", "load_spec", "parse_pattern", "find_hits"):
            if not hasattr(mod, attr):
                raise EngineError(f"patchspec 缺接口 {attr}（{p}）， refuse 继续")
        return mod
    raise EngineError("找不到 patchspec 引擎。试过: " + ", ".join(tried)
                      + "；可用 --patchspec 或环境变量 PATCHSPEC 指定")


class Spec:
    """spec 文件 + 目标字节，判定全部委托 patchspec。"""

    def __init__(self, path: Path, engine, cli_target: str = ""):
        self.path = Path(path)
        self.engine = engine
        self.cli_target = cli_target
        try:
            self.raw = engine.load_spec(self.path)
        except Exception as e:
            raise EngineError(f"spec {path} 无效: {e}")

    @property
    def name(self) -> str:
        return self.raw.get("name") or self.path.stem

    def target_path(self) -> Path:
        return self.engine.resolve_target(self.raw, self.path, self.cli_target)

    def read_target(self) -> tuple[Path, bytes]:
        p = self.target_path()
        try:
            return p, p.read_bytes()
        except OSError as e:
            raise EngineError(f"读不到目标 {p}: {e}")

    def check(self, data: bytes, ignore_hash=False) -> dict:
        """patchspec 的原始报告，加两个派生字段（不改判定）。"""
        rep = self.engine.run_check(self.raw, data, ignore_hash=ignore_hash)
        rep["worst_status"] = self.engine.worst_status(rep)
        rep["exit_code"] = self.engine.exit_code(rep)
        return rep

    def apply(self, data: bytes, allow_drift=True):
        return self.engine.apply_spec(self.raw, data, allow_drift=allow_drift)

    def patches(self):
        return self.raw["patches"]

    def write_back(self, new_raw: dict) -> None:
        self.path.write_text(json.dumps(new_raw, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")


# 退出码与内核完全一致，出口层**不新增码**（曾自造 4，和内核的 3 语义撞车）
EXIT_LEGEND = {
    0: "全部 ok / applied",
    1: "有 drifted（唯一命中但偏移变了）或 ambiguous",
    2: "有 lost（字节签名失效，补丁需重做）",
    3: "target sha256 与 spec 记录不符（版本门）",
}


def resolve_exit(rep: dict, strict_drift=False, max_severity: int | None = None) -> int:
    """在 patchspec 的退出码之上加 CI 分级策略，不改判定、不新增码。

    版本门（rc=3）优先：它说的是「你测的根本不是那个版本」，比单条补丁的
    死活更根本。但分级计数在 --json 与 stderr 里仍然完整可见（见 describe_counts）。
    """
    if not rep["hash_ok"]:
        return 3
    if strict_drift and rep["counts"].get("drifted"):
        return max(rep["exit_code"], 1)
    if max_severity is not None:
        sev = {"ok": 0, "applied": 0, "drifted": 1, "ambiguous": 2, "lost": 3}
        worst = max([sev.get(p["status"], 3) for p in rep["patches"]] + [0])
        return rep["exit_code"] if worst > max_severity else 0
    return rep["exit_code"]


def describe_counts(rep: dict) -> str:
    """无论版本门是否触发，都把 drifed/lost 计数如实写出来。

    P1 修复：hash 不符以前直接 return 4，升级时最想知道的「哪条还活着」被吞掉了。
    """
    c = rep["counts"]
    parts = [f"{k}={c[k]}" for k in ("ok", "drifted", "ambiguous", "applied", "lost") if c.get(k)]
    return " ".join(parts) or "empty"
