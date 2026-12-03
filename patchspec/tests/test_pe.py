"""真 PE 语料上的 pe.py 测试。

语料是 x86_64-w64-mingw32-gcc 产出的真 PE32+，不是手工拼的头。
没有语料时整组 skip，不让 CI 在缺文件时假装通过。
"""

import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
PE_PY = ROOT / "patchspec" / "pe.py"
CORPUS = ROOT / "A-line" / "corpus" / "pe"
SPEC = CORPUS / "minicheck-pe.spec.json"


def load_pe():
    spec = importlib.util.spec_from_file_location("pe_under_test", PE_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def have_corpus():
    return SPEC.is_file() and (CORPUS / "pe-v1.dll").is_file()


@unittest.skipUnless(have_corpus(), "缺 PE 语料")
class PeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pe = load_pe()
        cls.data = (CORPUS / "pe-v1.dll").read_bytes()
        cls.spec = json.loads(SPEC.read_text(encoding="utf-8"))
        cls.img = cls.pe.parse(cls.data)

    def test_is_pe(self):
        self.assertTrue(self.pe.is_pe(self.data))
        self.assertFalse(self.pe.is_pe(b"not a pe at all, definitely not" + b"\x00" * 64))

    def test_kind_and_base(self):
        self.assertEqual(self.img.kind, "PE32+")
        self.assertGreaterEqual(self.img.image_base, 0x140000000)
        self.assertTrue(any(s.name == ".text" for s in self.img.sections))

    def test_rva_lands_on_patch_bytes(self):
        """spec 里每条补丁的 rva 换算成文件偏移后，必须正好是 old 字节。"""
        for p in self.spec["patches"]:
            off = self.img.rva_to_off(p["rva"])
            old = bytes.fromhex(p["old"])
            self.assertEqual(self.data[off:off + len(old)], old,
                             "%s: rva 0x%x 换算到 0x%x 不是 old 字节"
                             % (p["id"], p["rva"], off))
            if p.get("before"):
                b = bytes.fromhex(p["before"])
                self.assertEqual(self.data[off - len(b):off], b,
                                 "%s: before 上下文不匹配" % p["id"])

    def test_off_rva_roundtrip(self):
        for p in self.spec["patches"]:
            off = self.img.rva_to_off(p["rva"])
            self.assertEqual(self.img.off_to_rva(off), p["rva"])

    def test_va_helpers(self):
        p = self.spec["patches"][0]
        off = self.img.rva_to_off(p["rva"])
        va = self.img.image_base + p["rva"]
        self.assertEqual(self.img.va_to_off(va), off)
        self.assertEqual(self.img.off_to_va(off), va)

    def test_section_lookup(self):
        p = self.spec["patches"][0]
        off = self.img.rva_to_off(p["rva"])
        self.assertEqual(self.img.section_of_off(off).name, ".text")

    def test_uninitialized_rva_raises(self):
        """.bss 这类 vsize > raw_size 的节，落在里面必须报错而不是给出错误偏移。"""
        bss = [s for s in self.img.sections if s.raw_size and s.vsize > s.raw_size]
        if not bss:
            self.skipTest("该 PE 没有未初始化节")
        s = bss[0]
        with self.assertRaises(self.pe.PeError):
            self.img.rva_to_off(s.vaddr + s.raw_size + 1)

    def test_out_of_range_rva_raises(self):
        with self.assertRaises(self.pe.PeError):
            self.img.rva_to_off(0x7FFF0000)


if __name__ == "__main__":
    unittest.main()
