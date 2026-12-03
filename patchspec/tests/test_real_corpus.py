#!/usr/bin/env python3
"""真实 ELF 语料回归：把 A-line/corpus 上的实测矩阵变成断言。

此前的真实语料结论只存在于文档里（「v11 漂移 +48」），文档不会在 CI 里
失败。这个文件把它变成门禁：内核行为一退化，测试立刻红。

语料不在就 skip（不是 fail），这样 clone 下来没跑 build.sh 的人不会误判。

跑法：python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import patchspec as ps

CORPUS = Path(__file__).resolve().parents[2] / "A-line" / "corpus"
SPEC = CORPUS / "minicheck.spec.json"

# Windows PE32+ 语料（mingw-w64 gcc 13.3 交叉编译的真 PE，非合成字节）
PE_CORPUS = CORPUS / "win"
PE_SPEC = PE_CORPUS / "minicheck-pe.spec.json"
PE_SHA = {
    # mingw 产出的 PE 不是可复现构建（重定位表/调试段每次不同，实测两次差 667 字节），
    # 所以这里不能 pin 整文件 sha256 —— pin 了就会在任何人重新编译时误报。
    # 改为 pin 真正决定判定结果的三件事：站点字节位置、站点所在的那段机器码、以及文件长度。
    "w1-gcc-O2.dll":   (0x994, "81fa00100000", 90964),
    "w1.1-gcc-O2.dll": (0x994, "81fa00100000", 90964),
    "w11-gcc-O2.dll":  (0x9F4, "81fa00100000", 90995),
    # -O0 版就是「签名已失效」的反例：站点字节必须找不到，偏移记 None
    "w2-gcc-O0.dll":   (None, "81fa00100000", 91139),
}

# 语料真值（2026-12-04 实测，sha256 全值）
SHA = {
    "v1-gcc-O2.so":    "2c3495957b71db05abf4b7423836cc632c4fbde037e05855d3797cb75b7e9aa9",
    "v11-gcc-O2.so":   "9a78f46febd2351bd49fb658b35926be0b5eb233119d8a5f73068a5ca9a3620c",
    "v2-gcc-O0.so":    "273e88c648a864dbece2d4d5de34d10264bdf0c5d6dd1ba19169e236e5fefd10",
    "v2b-gcc-O1.so":   "4d4dfa23deb4657a3cee887ea2c3bdb23e8251d33a90f29d627e16394b9c1eea",
    "v3-clang-O2.so":  "201b0d90e14cf275c587cafa8914e813977a2b41db19a74041434813c6610e9b",
}


def have_corpus():
    return SPEC.exists() and all((CORPUS / n).exists()
                                   for n in list(SHA) + ["v1.1-gcc-O2.so"])


@unittest.skipUnless(have_corpus(), "真实语料缺失（需在 A-line/corpus 跑 build.sh）")
class RealElfCorpus(unittest.TestCase):
    def setUp(self):
        self.spec = ps.load_spec(SPEC)

    def run_on(self, name, ignore_hash=False):
        data = (CORPUS / name).read_bytes()
        return ps.run_check(self.spec, data, ignore_hash=ignore_hash)

    def statuses(self, rep):
        return {p["id"]: p["status"] for p in rep["patches"]}

    def offsets(self, rep):
        return {p["id"]: p.get("offset") for p in rep["patches"]}

    def deltas(self, rep):
        return {p["id"]: p.get("delta") for p in rep["patches"]}

    # ---- 0. 语料本身没被人悄悄换掉 ----
    def test_corpus_sha256_pinned(self):
        import hashlib
        for name, want in SHA.items():
            got = hashlib.sha256((CORPUS / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"{name} 被改过，实测矩阵全部失效")

    # ---- 0b. 「改了一行源码」的语料不能是基线复制品 ----
    def test_v11_is_not_a_copy_of_v1(self):
        a = (CORPUS / "v1-gcc-O2.so").read_bytes()
        b = (CORPUS / "v1.1-gcc-O2.so").read_bytes()
        self.assertNotEqual(a, b, "v1.1 与 v1 字节完全相同：矩阵里那条用例等于假绿")

    # ---- 1. 基线：偏移精确命中，退出码 0 ----
    def test_v1_baseline_all_ok(self):
        rep = self.run_on("v1-gcc-O2.so")
        self.assertTrue(rep["hash_ok"], "基线自己 hash 就不符，spec 的 target 写错了")
        self.assertEqual(self.statuses(rep), {
            "clamp-4096-to-8192": "ok",
            "verify-minlen-8-to-4": "ok",
        })
        self.assertEqual(self.offsets(rep), {
            "clamp-4096-to-8192": 0x5B4,
            "verify-minlen-8-to-4": 0x614,
        })
        self.assertEqual(ps.exit_code(rep), 0)

    # ---- 2. 核心场景：同编译器同 -O2、只改源码 → 漂移但全部存活 ----
    def test_v11_same_opt_drifted_not_lost(self):
        rep = self.run_on("v11-gcc-O2.so", ignore_hash=True)
        self.assertEqual(self.statuses(rep), {
            "clamp-4096-to-8192": "drifted",
            "verify-minlen-8-to-4": "drifted",
        }, "同 -O2 小改源码后站点必须存活；变 lost 说明引擎退化成死偏移匹配")
        self.assertEqual(self.deltas(rep), {
            "clamp-4096-to-8192": 48,
            "verify-minlen-8-to-4": 48,
        })
        self.assertEqual(self.offsets(rep), {
            "clamp-4096-to-8192": 0x5E4,
            "verify-minlen-8-to-4": 0x644,
        })
        self.assertEqual(ps.exit_code(rep), 1)

    # ---- 3. 版本门：hash 不符必须拦住 ----
    def test_v11_hash_gate_blocks(self):
        rep = self.run_on("v11-gcc-O2.so")          # 不给 ignore_hash
        self.assertFalse(rep["hash_ok"])
        self.assertEqual(ps.exit_code(rep), 3)

    # ---- 4. 边界：换优化级别 = 重写，不是漂移 ----
    def test_v2_O0_is_total_loss(self):
        rep = self.run_on("v2-gcc-O0.so", ignore_hash=True)
        self.assertEqual(set(self.statuses(rep).values()), {"lost"},
                         "换 -O0 必须全 lost；若报 drifted，说明签名太短在乱认")
        self.assertEqual(ps.exit_code(rep), 2)

    # ---- 5. 换编译器：能救一部分，救不回来的是 lost ----
    def test_v2b_O1_drifted(self):
        rep = self.run_on("v2b-gcc-O1.so", ignore_hash=True)
        st = self.statuses(rep)
        self.assertEqual(st["clamp-4096-to-8192"], "drifted")
        self.assertEqual(st["verify-minlen-8-to-4"], "drifted")
        self.assertEqual(self.deltas(rep)["clamp-4096-to-8192"], 136)

    def test_v3_clang_partial(self):
        rep = self.run_on("v3-clang-O2.so", ignore_hash=True)
        st = self.statuses(rep)
        self.assertEqual(st["clamp-4096-to-8192"], "drifted")
        self.assertEqual(self.deltas(rep)["clamp-4096-to-8192"], 56)
        self.assertEqual(st["verify-minlen-8-to-4"], "lost")
        self.assertEqual(ps.exit_code(rep), 2)

    # ---- 6. apply 闭环：真 ELF 上改完长度不变、只有该改的字节变 ----
    def test_apply_on_real_elf_changes_only_target_bytes(self):
        data = (CORPUS / "v11-gcc-O2.so").read_bytes()
        out, applied, skipped, rep = ps.apply_spec(self.spec, data, allow_drift=True)
        self.assertEqual(skipped, [], f"不该有跳过：{skipped}")
        self.assertEqual(len(applied), 2)
        self.assertEqual(len(out), len(data), "原地补丁不许改文件长度")
        diff = [i for i in range(len(data)) if data[i] != out[i]]
        self.assertEqual(len(diff), 2, f"只应改 2 字节，实际改了 {len(diff)}: {[
            hex(i) for i in diff[:8]]}")
        # 两条补丁各改一个立即数：cmp 的 imm 位
        self.assertEqual(diff, [0x5E5, 0x645])


if __name__ == "__main__":
    unittest.main(verbosity=2)



def have_pe_corpus():
    return PE_SPEC.exists() and all((PE_CORPUS / n).exists() for n in PE_SHA)


@unittest.skipUnless(have_pe_corpus(), "PE 语料缺失（需在 A-line/corpus/win 跑 build.sh）")
class RealPeCorpus(unittest.TestCase):
    """Windows PE32+ 上的同一条判定链：ok / drifted / lost，以及 apply 闭环。

    存在的意义：内核不含任何格式解析逻辑，但「格式无关」这句话必须有真 PE 兜住，
    否则跨架构可用只是 ARM64 上的一个推测。
    """

    def setUp(self):
        self.spec = ps.load_spec(PE_SPEC)

    def run_on(self, name):
        return ps.run_check(self.spec, (PE_CORPUS / name).read_bytes(), ignore_hash=True)

    def statuses(self, rep):
        return {p["id"]: p["status"] for p in rep["patches"]}

    def test_pe_sites_are_pinned(self):
        """pin 站点位置与机器码，不 pin 整文件哈希。

        原因：mingw 的 PE 输出不可复现（重定位表 + 调试段每次都不同，实测差 667 字节），
        整文件哈希会在任何人在自己机器上重编后立刻误报，反而让这条门失去可信度。
        真正决定判定结果的是「这段字节在哪个偏移」，pin 这个才是有意义的。
        """
        for name, (want_off, want_bytes, _n) in PE_SHA.items():
            data = (PE_CORPUS / name).read_bytes()
            pat = bytes.fromhex(want_bytes)
            hits, i = [], 0
            while (i := data.find(pat, i)) >= 0:
                hits.append(i); i += 1
            if want_off is None:
                # 反例文件：站点本该消失，找到了反而说明签名在乱认
                self.assertEqual(hits, [], f"{name}: 这是 -O0 反例，站点不该命中")
                continue
            self.assertEqual(len(hits), 1, f"{name}: 站点字节应唯一命中，实际 {len(hits)} 处")
            self.assertEqual(hits[0], want_off,
                             f"{name}: 站点偏移变了（want 0x{want_off:x}, got 0x{hits[0]:x}），"
                             f"布局已变，PE 实测矩阵全部失效")

    def test_pe_is_really_a_pe(self):
        # 不解析 PE 结构，只确认它确实是 MZ/PE 而不是被人换成 .so 改名
        for name in PE_SHA:
            head = (PE_CORPUS / name).read_bytes()[:2]
            self.assertEqual(head, b"MZ", f"{name} 不是 PE 文件")

    def test_pe_w1_baseline_ok(self):
        rep = self.run_on("w1-gcc-O2.dll")
        self.assertEqual(self.statuses(rep), {"clamp-4096-to-8192": "ok"})
        self.assertEqual(ps.exit_code(rep), 0)

    def test_pe_same_opt_ok_not_drifted(self):
        rep = self.run_on("w1.1-gcc-O2.dll")
        self.assertEqual(self.statuses(rep), {"clamp-4096-to-8192": "ok"},
                         "同 -O2 只改 mc_sum 时应原位命中；变 drifted 说明签名太短在乱认")

    def test_pe_real_relocation_drifted(self):
        rep = self.run_on("w11-gcc-O2.dll")
        self.assertEqual(self.statuses(rep), {"clamp-4096-to-8192": "drifted"})
        self.assertEqual(rep["patches"][0]["delta"], 96)
        self.assertEqual(ps.exit_code(rep), 1)

    def test_pe_O0_is_lost(self):
        rep = self.run_on("w2-gcc-O0.dll")
        self.assertEqual(self.statuses(rep), {"clamp-4096-to-8192": "lost"},
                         "换 -O0 必须 lost；若报 drifted 说明签名在乱认")
        self.assertEqual(ps.exit_code(rep), 2)

    def test_pe_apply_changes_exactly_one_byte(self):
        data = (PE_CORPUS / "w11-gcc-O2.dll").read_bytes()
        out, applied, skipped, _ = ps.apply_spec(self.spec, data, allow_drift=True)
        self.assertEqual(skipped, [])
        self.assertEqual(len(applied), 1)
        self.assertEqual(len(out), len(data), "原地补丁不许改 PE 文件长度")
        diff = [i for i in range(len(data)) if data[i] != out[i]]
        self.assertEqual(len(diff), 1, f"只应改 1 字节，实际 {[hex(i) for i in diff]}")
        self.assertEqual((data[diff[0]], out[diff[0]]), (0x10, 0x20))
