#!/usr/bin/env python3
"""patchspec 自测：四种判定 + 应用 + 版本门 + 与 bytepin 的同场景对拍。

跑法：python3 -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import patchspec as ps

SHIFT = 0x200
SITE_JNZ = bytes.fromhex("0f85c8010000")      # 条件跳转，6 字节
SITE_EPI = bytes.fromhex("5dc390909090")      # 收尾，6 字节
SITE_CALL = bytes.fromhex("e8123400004c89e7")  # 校验调用，8 字节


def filler(n, seed=13, mul=7):
    return bytes(((i * mul) + seed) & 0xFF for i in range(n))


def place(buf, off, blob):
    assert off + len(blob) <= len(buf), "夹具越界：%#x+%d > %d" % (off, len(blob), len(buf))
    buf[off:off + len(blob)] = blob


def build_targets():
    """v1 = 基准；v2 = 开头插 0x200 字节，CALL 的 opcode 被改，另复制一份 EPI 制造歧义。"""
    v1 = bytearray(filler(4096))
    place(v1, 0x100, SITE_JNZ)
    place(v1, 0x300, SITE_EPI)
    place(v1, 0x800, SITE_CALL)

    v2 = bytearray(filler(4096 + SHIFT))
    place(v2, 0x100 + SHIFT, SITE_JNZ)
    place(v2, 0x300 + SHIFT, SITE_EPI)
    place(v2, 0x800 + SHIFT, b"\xe9" + SITE_CALL[1:])   # opcode 变了 -> lost
    place(v2, 0x700, SITE_EPI)                          # 第二份 -> ambiguous
    return bytes(v1), bytes(v2)


SPEC = {
    "name": "libfoo",
    "target": {"sha256": ""},
    "patches": [
        {"id": "jnz-to-nop", "expect": 0x100,
         "old": "0f 85 ?? ?? ?? ??", "new": "90 90 90 90 90 90"},
        {"id": "epilogue", "expect": 0x300,
         "old": "5d c3 90 90 90 90", "new": "5d c3 90 90 90 91"},
        {"id": "verify-call", "expect": 0x800,
         "old": "e8 12 34 00 00 4c 89 e7", "new": "90 90 90 90 90 4c 89 e7"},
    ],
}


def spec_of(*ids):
    return {"name": "x", "patches": [dict(p) for p in SPEC["patches"] if p["id"] in ids]}


class T(unittest.TestCase):
    def setUp(self):
        self.v1, self.v2 = build_targets()

    # --- 定位 ---
    def test_v1_all_ok(self):
        rep = ps.run_check(spec_of("jnz-to-nop", "epilogue", "verify-call"), self.v1)
        self.assertEqual(rep["counts"][ps.OK], 3)
        self.assertEqual(ps.exit_code(rep), 0)

    def test_v2_drift_and_ambiguous_and_lost(self):
        rep = ps.run_check(SPEC, self.v2)
        st = {p["id"]: p for p in rep["patches"]}
        self.assertEqual(st["jnz-to-nop"]["status"], ps.DRIFTED)
        self.assertEqual(st["jnz-to-nop"]["delta"], SHIFT)
        self.assertEqual(st["jnz-to-nop"]["offset"], 0x100 + SHIFT)
        self.assertEqual(st["epilogue"]["status"], ps.AMBIGUOUS)
        self.assertEqual(len(st["epilogue"]["hits"]), 2)
        self.assertEqual(st["verify-call"]["status"], ps.LOST)
        self.assertEqual(ps.exit_code(rep), 2)

    def test_wildcard_is_real(self):
        # 只带两个非通配字节也不该误命中：这里靠上下文收敛
        data = self.v1
        # 上下文取真实字节，而不是猜
        p = {"id": "ctx", "old": "0f 85 ?? ?? ?? ??", "new": "90 90 90 90 90 90",
             "expect": 0x100,
             "before": data[0xFC:0x100].hex(),
             "after": data[0x106:0x109].hex()}
        r = ps.check_patch(data, p)
        self.assertEqual(r["status"], ps.OK)
        bad = dict(p, before="de ad be ef")
        self.assertEqual(ps.check_patch(data, bad)["status"], ps.LOST)

    def test_applied_state(self):
        out, applied, _, _ = ps.apply_spec(spec_of("jnz-to-nop"), self.v1)
        self.assertEqual(applied, ["jnz-to-nop"])
        rep = ps.run_check(spec_of("jnz-to-nop"), out)
        self.assertEqual(rep["counts"][ps.APPLIED], 1)
        self.assertEqual(ps.exit_code(rep), 0)   # 已打过不算失败

    def test_hash_gate(self):
        spec = spec_of("jnz-to-nop")
        spec["target"] = {"sha256": "0" * 64}
        rep = ps.run_check(spec, self.v1)
        self.assertFalse(rep["hash_ok"])
        self.assertEqual(ps.exit_code(rep), 3)

    def test_old_new_length_must_match(self):
        with self.assertRaises(ps.SpecError):
            ps.normalize_patch({"id": "z", "old": "4889d8", "new": "31c0"})

    def test_legacy_keys_still_work(self):
        r = ps.check_patch(self.v1, {"id": "legacy", "orig": "0f85c8010000",
                                     "patched": "909090909090", "offset_hint": 0x100})
        self.assertEqual(r["status"], ps.OK)
        self.assertEqual(r["offset"], 0x100)

    # --- 应用 ---
    def test_apply_writes_bytes_and_skips_bad(self):
        out, applied, skipped, _ = ps.apply_spec(SPEC, self.v2)
        off = 0x100 + SHIFT
        self.assertEqual(out[off:off + 6], b"\x90" * 6)
        self.assertIn("jnz-to-nop", applied)
        self.assertEqual(out[0x300 + SHIFT:0x300 + SHIFT + 6], SITE_EPI)  # 歧义未动
        self.assertIn(("epilogue", ps.AMBIGUOUS), skipped)
        self.assertIn(("verify-call", ps.LOST), skipped)
        self.assertEqual(len(out), len(self.v2))                          # 尺寸守恒

    def test_apply_then_all_applied(self):
        out, applied, skipped, _ = ps.apply_spec(spec_of("jnz-to-nop", "verify-call"), self.v1)
        self.assertEqual(sorted(applied), ["jnz-to-nop", "verify-call"])
        self.assertEqual(skipped, [])
        post = ps.run_check(spec_of("jnz-to-nop", "verify-call"), out)
        self.assertEqual(post["counts"][ps.APPLIED], 2)

    # --- CLI ---
    def test_cli_check_json_and_exit(self):
        with tempfile.TemporaryDirectory() as d:
            tgt = Path(d) / "libfoo.bin"
            tgt.write_bytes(self.v2)
            sp = Path(d) / "s.json"
            sp.write_text(json.dumps(SPEC, ensure_ascii=False), encoding="utf-8")
            rc = ps.main(["check", str(sp), "--target", str(tgt), "--json"])
            self.assertEqual(rc, 2)

    def test_cli_apply_to_out(self):
        with tempfile.TemporaryDirectory() as d:
            tgt = Path(d) / "libfoo.bin"
            tgt.write_bytes(self.v1)
            sp = Path(d) / "s.json"
            sp.write_text(json.dumps(SPEC, ensure_ascii=False), encoding="utf-8")
            dst = Path(d) / "patched.bin"
            rc = ps.main(["apply", str(sp), "--target", str(tgt),
                          "--out", str(dst), "--ignore-hash"])
            self.assertEqual(rc, 0)
            self.assertEqual(dst.read_bytes()[0x100:0x106], b"\x90" * 6)

    # --- lint：空操作补丁必须被拦 ---
    def test_lint_rejects_noop_patch(self):
        noop = {"name": "n", "target": {"sha256": ""}, "patches": [
            {"id": "dead", "expect": 0, "old": "81 68 60 38", "new": "81 68 60 38"}]}
        probs = ps.lint_spec(noop)
        self.assertEqual([p["level"] for p in probs], ["error"])
        self.assertIn("空操作", probs[0]["msg"])
        # 空操作补丁在 check 阶段就进不去，不能等打出「全绿但零改动」
        with tempfile.TemporaryDirectory() as d:
            tgt = Path(d) / "t.bin"
            tgt.write_bytes(self.v1)
            sp = Path(d) / "s.json"
            sp.write_text(json.dumps(noop, ensure_ascii=False), encoding="utf-8")
            self.assertEqual(ps.main(["check", str(sp), "--target", str(tgt)]), 2)
            self.assertEqual(ps.main(["lint", str(sp)]), 2)

    def test_lint_allows_wildcard_that_changes_bytes(self):
        # old 带通配 -> 即使 new 与已填字节相同，实际仍会改写被通配的字节，不是空操作
        w = {"name": "w", "target": {"sha256": ""}, "patches": [
            {"id": "w1", "expect": 0, "old": "0f 85 ?? ?? ?? ??",
             "new": "90 90 90 90 90 90"}]}
        self.assertEqual(ps.lint_errors(ps.lint_spec(w)), [])

    # --- 版本门：rc 被压成 3，但分级信号不许丢 ---
    def test_hash_gate_keeps_grading(self):
        rep = ps.run_check(SPEC, self.v2)          # 不 ignore_hash，且 target.sha256 为空
        rep["hash_ok"] = False                      # 模拟版本门命中
        rep["gate_hit"] = True
        self.assertEqual(ps.exit_code(rep), 3)
        self.assertEqual(ps.patch_exit_code(rep), 2, "补丁全丢的分级信号必须还在")
        self.assertEqual(rep["counts"][ps.LOST], 1)

    # --- 字节序诊断：只提示，不改判定、不改文件 ---
    def test_byte_order_suspicion_reported(self):
        wrong = {"name": "bo", "target": {"sha256": ""}, "patches": [
            {"id": "bo", "expect": 0, "old": "52 80 00 00", "new": "de ad be ef"}]}
        # 目标是真 ELF，里面确实有 4 字节的 00 00 80 52（mov w0,#0 的文件形态）
        data = (Path(__file__).resolve().parents[2] / "A-line" / "corpus"
                / "v1-gcc-O2.so")
        if not data.exists():
            self.skipTest("真实语料缺失")
        rep = ps.run_check(wrong, data.read_bytes(), ignore_hash=True)
        e = rep["patches"][0]
        self.assertEqual(e["status"], ps.LOST, "诊断不许改变判定")
        self.assertIn("suspicion", e, "写错字节序必须给出提示，不能静默 lost")
        self.assertEqual(e["suspicion"]["kind"], "byte-order")
        self.assertEqual(e["suspicion"]["reversed_hex"], "00008052")
        self.assertEqual(len(e["suspicion"]["reversed_hits"]), 5,
                         "00008052 在 v1 里应命中 5 处")
        self.assertEqual(ps.exit_code(rep), 2, "诊断不影响退出码")

    def test_byte_order_suspicion_never_applied(self):
        wrong = {"name": "bo", "target": {"sha256": ""}, "patches": [
            {"id": "bo", "expect": 0, "old": "52 80 00 00", "new": "de ad be ef"}]}
        src = Path(__file__).resolve().parents[2] / "A-line" / "corpus" / "v1-gcc-O2.so"
        if not src.exists():
            self.skipTest("真实语料缺失")
        data = src.read_bytes()
        out, applied, skipped, rep = ps.apply_spec(wrong, data, allow_drift=True)
        self.assertEqual(applied, [], "带 suspicion 的补丁绝不能被应用")
        self.assertEqual(out, data, "文件必须一字节未变")
        self.assertIn("bo", [x[0] for x in skipped])

    # --- 短签名：warn 是实测兜出来的底线，不是保守 ---
    def test_lint_warns_2byte_signature_without_context(self):
        # 2 字节签名报 ok 不携带信息：同文件随机 2 字节串恰好命中一处的概率仅 0.7%
        short = {"name": "s", "target": {"sha256": ""}, "patches": [
            {"id": "s1", "expect": 1460, "old": "3f04", "new": "3f08"}]}
        probs = ps.lint_spec(short)
        self.assertTrue(any(p["level"] == "warn" and "2 字节" in p["msg"] for p in probs), probs)
        # warn 不是 error：不拦执行，但绝不能静默
        self.assertEqual(ps.lint_errors(probs), [])

    def test_lint_flags_byte_order_typo(self):
        typo = {"name": "t", "target": {"sha256": ""}, "patches": [
            {"id": "t1", "expect": 0, "old": "52 80 00 00", "new": "00 00 80 52"}]}
        msgs = [q["msg"] for q in ps.lint_spec(typo)]
        self.assertTrue(any("字节反转" in m for m in msgs), msgs)


if __name__ == "__main__":
    unittest.main(argv=["x"], verbosity=2)
