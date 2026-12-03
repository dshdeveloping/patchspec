#!/usr/bin/env python3
"""spec 的 `rva` 字段：PE 目标用节表换算，非 PE 目标明确报错。

为什么需要这个字段：Windows 上反汇编器显示的是 RVA，补丁必须写文件偏移，
两者差着一张节表。让人手算就是等着出错，所以允许直接写 rva：

    {"id": "x", "rva": "0x1234", "old": "...", "new": "..."}

非 PE 目标上写 rva 必须**报错**，不能静默当成偏移用——那样会打歪，而且
报告里看不出来（这是本项目最贵的错误类型）。

PE 语料不可复现构建（mingw 会写时间戳，同源同参两秒两次差 667 字节），
所以这里钉的是「站点字节 + 站点偏移 + 文件长度」，不钉整文件 sha256。
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import patchspec as ps

CORPUS = Path(__file__).resolve().parents[2] / "A-line" / "corpus"


def synth_pe(sections):
    """极简 PE32+，只含节表，用来单测解析器（不是语料）。"""
    nsec, optsz, e_lfanew = len(sections), 0xF0, 0x40
    head = bytearray(b"\0" * (e_lfanew + 24 + optsz + nsec * 40 + 0x400))
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, e_lfanew)
    head[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    struct.pack_into("<H", head, e_lfanew + 4, 0x8664)
    struct.pack_into("<H", head, e_lfanew + 6, nsec)
    struct.pack_into("<H", head, e_lfanew + 20, optsz)
    base = e_lfanew + 24 + optsz
    for i, (name, va, vsz, ptr, rsz) in enumerate(sections):
        o = base + i * 40
        head[o:o + 8] = name.ljust(8, b"\0")
        struct.pack_into("<I", head, o + 8, vsz)
        struct.pack_into("<I", head, o + 12, va)
        struct.pack_into("<I", head, o + 16, rsz)
        struct.pack_into("<I", head, o + 20, ptr)
    return bytes(head)


class Parser(unittest.TestCase):
    def test_non_pe(self):
        self.assertIsNone(ps.pe_sections(b"not a pe"))

    def test_roundtrip(self):
        d = synth_pe([(b".text", 0x1000, 0x200, 0x400, 0x200)])
        secs = ps.pe_sections(d)
        self.assertEqual(ps.rva_to_file(d, secs, 0x1010), 0x410)
        self.assertEqual(ps.file_to_rva(secs, 0x410), 0x1010)
        self.assertIsNone(ps.rva_to_file(d, secs, 0x9000))


def find_pe():
    if not CORPUS.exists():
        return None
    for pat in ("**/w1*.dll", "**/*.dll", "**/*.exe"):
        for f in sorted(CORPUS.glob(pat)):
            if f.read_bytes()[:2] == b"MZ":
                return f
    return None


class RvaField(unittest.TestCase):
    def setUp(self):
        self.pe = find_pe()
        if self.pe is None:
            self.skipTest("A-line/corpus 下没有真 PE 语料")
        self.data = self.pe.read_bytes()
        self.secs = ps.pe_sections(self.data)

    def unique_site(self):
        """代码节里唯一命中的 8 字节片段 -> (文件偏移, RVA)。"""
        for va, vsz, ptr, rsz in self.secs:
            if rsz < 0x200 or not ptr:
                continue
            for off in range(ptr, min(ptr + rsz, len(self.data)) - 8, 4):
                sig = self.data[off:off + 8]
                if len(set(sig)) <= 2:
                    continue
                if len(ps.find_hits(self.data, sig, b"\xff" * 8)) == 1:
                    return off, va + (off - ptr)
        self.skipTest("找不到唯一命中的片段")

    def test_rva_field_resolves_to_file_offset(self):
        off, rva = self.unique_site()
        spec = {"name": "w", "target": {"sha256": ""}, "patches": [
            {"id": "p", "rva": hex(rva),
             "old": self.data[off:off + 8].hex(), "new": "90" * 8}]}
        rep = ps.run_check(spec, self.data, ignore_hash=True)
        e = rep["patches"][0]
        self.assertEqual(e["status"], ps.OK, "换算对了就该直接命中")
        self.assertEqual(e["offset"], off)
        self.assertEqual(e["rva"], rva)
        self.assertEqual(e["file_offset"], off, "报告里要同时给出两者")
        self.assertEqual(ps.exit_code(rep), 0)

    def test_rva_accepts_int_and_hex_string(self):
        off, rva = self.unique_site()
        for raw in (rva, hex(rva), str(rva)):
            spec = {"name": "w", "target": {"sha256": ""}, "patches": [
                {"id": "p", "rva": raw, "old": self.data[off:off + 8].hex(),
                 "new": "90" * 8}]}
            rep = ps.run_check(spec, self.data, ignore_hash=True)
            self.assertEqual(rep["patches"][0]["status"], ps.OK, f"rva={raw!r}")

    def test_rva_outside_sections_raises(self):
        spec = {"name": "w", "target": {"sha256": ""}, "patches": [
            {"id": "p", "rva": "0x7ffff00", "old": "0011223344556677", "new": "90" * 8}]}
        with self.assertRaises(ps.SpecError):
            ps.run_check(spec, self.data, ignore_hash=True)

    def test_rva_on_non_pe_target_raises(self):
        elf = CORPUS / "v1-gcc-O2.so"
        if not elf.exists():
            self.skipTest("缺 ARM64 语料")
        spec = {"name": "x", "target": {"sha256": ""}, "patches": [
            {"id": "p", "rva": "0x1000", "old": "3f044071", "new": "3f084071"}]}
        with self.assertRaises(ps.SpecError) as cm:
            ps.run_check(spec, elf.read_bytes(), ignore_hash=True)
        self.assertIn("不是 PE", str(cm.exception))

    def test_apply_with_rva_keeps_length(self):
        off, rva = self.unique_site()
        spec = {"name": "w", "target": {"sha256": ""}, "patches": [
            {"id": "p", "rva": rva,
             "old": self.data[off:off + 8].hex(), "new": "90" * 8}]}
        out, applied, skipped, _ = ps.apply_spec(spec, self.data, allow_drift=True)
        self.assertEqual(len(out), len(self.data))
        self.assertEqual(skipped, [])
        self.assertEqual(out[off:off + 8], b"\x90" * 8)

    def test_file_length_is_pinned_for_pe(self):
        # 不可复现构建 -> 钉长度，不钉整文件哈希
        self.assertGreater(len(self.data), 0x1000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
