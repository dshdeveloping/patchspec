#!/usr/bin/env python3
"""patcheck 出口层回归测试。

重点不是「功能能跑」，而是钉住三个已修缺陷不再复发：
  * P0-1 strict-drift 下 JUnit 必须记 failure（曾经 failures="0"，CI 误放行）
  * P0-2 打印的退出码必须等于真实 rc（曾经打印 3、实际 4）
  * P1  版本门触发时不能吞掉 drifted/lost 计数

外加一条红线：出口层里不许出现任何判定实现。

跑法：python3 -m unittest discover -s tests   （在 patcheck/ 下）
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import os as _os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
CORPUS = REPO / "A-line" / "corpus"
SPEC = CORPUS / "minicheck.spec.json"
sys.path.insert(0, str(ROOT / "src"))

import patcheck  # noqa: E402
from patcheck import engine, report  # noqa: E402

V1 = CORPUS / "v1-gcc-O2.so"
V11 = CORPUS / "v11-gcc-O2.so"
V2B = CORPUS / "v2b-gcc-O1.so"
V3 = CORPUS / "v3-clang-O2.so"
V0 = CORPUS / "v2-gcc-O0.so"


def have_corpus() -> bool:
    return SPEC.exists() and all(p.exists() for p in (V1, V11, V2B, V3, V0))


def run_cli(*args, cwd=None):
    """用 -m 调真实 CLI，返回 (rc, stdout)。"""
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    p = subprocess.run([sys.executable, "-m", "patcheck", *args],
                       capture_output=True, text=True, env=env, cwd=cwd or str(CORPUS))
    return p.returncode, p.stdout, p.stderr


def make_spec(tmp: Path, patches, target=None) -> Path:
    sp = tmp / "s.json"
    sp.write_text(json.dumps({"name": "t", "target": target or {}, "patches": patches},
                             ensure_ascii=False), encoding="utf-8")
    return sp


# --------------------------------------------------------------- 合成夹具

def build_pair(tmp: Path):
    """造一对合成目标：base 全 ok，shifted 整体后移 48 字节。"""
    body = bytearray(bytes((i * 7 + 13) & 0xFF for i in range(0x800)))
    A = bytes.fromhex("3f044071")
    B = bytes.fromhex("3f1c0071")
    body[0x100:0x104] = A
    body[0x300:0x304] = B
    base = tmp / "base.bin"
    base.write_bytes(bytes(body))
    shift = tmp / "shift.bin"
    shift.write_bytes(bytes(body[:0x40]) + b"\x00" * 48 + bytes(body[0x40:]))
    patches = [
        {"id": "pa", "expect": 0x100, "old": "3f044071", "new": "3f084071"},
        {"id": "pb", "expect": 0x300, "old": "3f1c0071", "new": "3f0c0071"},
    ]
    spec = make_spec(tmp, patches)
    return spec, base, shift


class TestEngineIsThin(unittest.TestCase):
    """红线：出口层不许自带引擎。"""

    def test_no_matching_logic_in_src(self):
        bad = []
        for f in (ROOT / "src" / "patcheck").glob("*.py"):
            text = f.read_text(encoding="utf-8")
            for pat in (r"def\s+find_hits", r"def\s+run_check(msg)",
                        r"def\s+parse_pattern_KERNEL", r"def\s+apply_spec_KERNEL"):
                if re.search(pat.replace("(msg)", "").replace("_KERNEL", ""), text):
                    bad.append(f"{f.name}:{pat}")
        self.assertEqual(bad, [], f"出口层出现了判定实现: {bad}")

    def test_engine_contract_asserted(self):
        eng = engine.load_patchspec()
        for attr in ("run_check", "apply_spec", "load_spec",
                     "parse_pattern", "find_hits", "worst_status", "exit_code"):
            self.assertTrue(hasattr(eng, attr), f"patchspec 缺 {attr}")


class TestP0JunitStrictDrift(unittest.TestCase):
    """P0-1：strict-drift 时 JUnit 必须记 failure，退出码必须同时是失败。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.spec, self.base, self.shift = build_pair(self.tmp)

    def _check(self, target, *extra):
        return run_cli("check", str(self.spec), "--target", str(target), *extra)

    def test_strict_drift_junit_has_failure(self):
        """strict-drift 提高门槛，但 XML 与 rc 仍然必须一致。"""
        xml = self.tmp / "r.xml"
        rc, out, _ = self._check(self.shift, "--strict-drift", "--junit", str(xml))
        self.assertEqual(rc, 1, "strict-drift 必须返回非 0")
        body = xml.read_text(encoding="utf-8")
        self.assertNotIn('failures="0"', body, "strict-drift 下 failures 不能是 0")
        self.assertIn("<failure", body)
        self.assertIn('failures="2"', body)

    def test_junit_never_contradicts_exit_code(self):
        """铁律：XML 失败集合必须与退出码一致。
        曾经 rc=1 而 failures="0" —— CI 只看 XML 会全绿，用户却拿到非 0。"""
        xml = self.tmp / "ok.xml"
        rc, _, _ = self._check(self.shift, "--junit", str(xml))
        self.assertEqual(rc, 1, "有 drifted 时内核退出码就是 1")
        body = xml.read_text(encoding="utf-8")
        # rc=1 → 两条 drifted 都必须落成 failure
        self.assertIn('failures="2"', body, "rc=1 时 XML 却说 0 失败，两者矛盾")
        self.assertEqual(body.count("<failure"), 2)

    def test_clean_target_all_green_in_xml(self):
        xml = self.tmp / "clean.xml"
        rc, _, _ = self._check(self.base, "--junit", str(xml))
        self.assertEqual(rc, 0)
        body = xml.read_text(encoding="utf-8")
        self.assertIn('failures="0"', body)
        self.assertNotIn("<failure", body)


class TestP0ExitCodeMatchesPrint(unittest.TestCase):
    """P0-2：stdout 里打印的 exit 必须等于真实进程 rc。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.spec, self.base, self.shift = build_pair(self.tmp)

    def test_printed_exit_equals_rc(self):
        for target, want in ((self.base, 0), (self.shift, 0)):
            rc, out, _ = run_cli("check", str(self.spec), "--target", str(target))
            printed = re.search(r"exit (\d+)$", out.strip())
            self.assertIsNotNone(printed, f"没找到 exit 行:\n{out}")
            self.assertEqual(int(printed.group(1)), rc,
                             f"打印 exit {printed.group(1)} 但真实 rc={rc}")

    def test_version_gate_prints_three(self):
        """hash 不符时打印的码必须是 3（内核码），且与实际 rc 一致。"""
        sp = make_spec(self.tmp, [{"id": "pa", "expect": 0x100,
                                    "old": "3f044071", "new": "3f084071"}],
                       target={"sha256": "0" * 64})
        rc, out, err = run_cli("check", str(sp), "--target", str(self.base))
        self.assertEqual(rc, 3, "出口层不再自造码，版本门沿用内核的 3")
        self.assertIn("exit 3", out + err)


class TestP1VersionGateKeepsCounts(unittest.TestCase):
    """P1：版本门触发时，drifted/lost 的计数仍要可见。"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.spec, self.base, self.shift = build_pair(self.tmp)

    def test_hash_mismatch_still_reports_drift(self):
        sp = make_spec(self.tmp, [{"id": "pa", "expect": 0x100,
                                    "old": "3f044071", "new": "3f084071"}],
                       target={"sha256": "0" * 64})
        rc, out, err = run_cli("check", str(sp), "--target", str(self.shift))
        self.assertEqual(rc, 3)
        # 版本门触发时计数写到 stderr，但必须仍然可见
        self.assertIn("drifted=1", out + err, "版本门把 drifted 计数吞掉了")


class TestSpecLint(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_lint_catches_real_problems(self):
        sp = make_spec(self.tmp, [
            {"id": "noop", "old": "3f044071", "new": "3f044071", "expect": 0x100},
            {"id": "weak", "old": "3f", "new": "4f", "expect": 0x200},
            {"id": "overlap", "old": "3f044071", "new": "3f084071", "expect": 0x200},
            {"id": "no-expect", "old": "3f044071", "new": "3f084071"},
        ])
        rc, out, _ = run_cli("lint", str(sp), "--no-target")
        self.assertEqual(rc, 1, "lint 有 error 必须返回非 0")
        for code in ("noop", "weak-signature", "overlap", "no-expect"):
            self.assertIn(f"[{code}]", out, f"lint 漏了 {code}")

    def test_lint_clean_spec(self):
        sp = make_spec(self.tmp, [
            {"id": "ok1", "old": "3f04 40 71", "new": "3f08 40 71",
             "expect": 0x100, "note": "clamp 上限 4096->8192"}])
        rc, out, err = run_cli("lint", str(sp))
        self.assertEqual(rc, 0, f"lint 合法 spec 应为 0\n{out}\n{err}")
        self.assertIn("干净", out)
        self.assertNotIn("Traceback", err, "目标缺失时 lint 不该崩")


@unittest.skipUnless(have_corpus(), "语料缺失：先在 A-line/corpus 跑 build.sh")
class TestRealArm64Corpus(unittest.TestCase):
    """真实 aarch64 ELF 上的出口层行为，与内核测试互补（这里验出口）。"""

    def check(self, target, *extra):
        return run_cli("check", str(SPEC), "--target", str(target),
                       "--ignore-hash", *extra)

    def test_baseline_green(self):
        rc, out, _ = self.check(V1)
        self.assertEqual(rc, 0)
        self.assertIn("ok=2", out)

    def test_same_opt_small_edit_drifted(self):
        """同 -O2 只改几行源码：必须 drifted（不是 lost），这是主打场景。"""
        rc, out, _ = self.check(V11)
        self.assertEqual(rc, 1)
        self.assertIn("drifted=2", out)
        self.assertNotIn("lost", out)

    def test_O0_is_total_loss(self):
        rc, out, _ = self.check(V0)
        self.assertEqual(rc, 2)
        self.assertIn("lost=2", out)
        self.assertNotIn("drifted", out)

    def test_relocate_write_roundtrip(self):
        """relocate --write 后重跑必须变绿，且清掉已失效的 sha256。"""
        tmp = Path(tempfile.mkdtemp()) / "s.json"
        tmp.write_text(SPEC.read_text(encoding="utf-8"), encoding="utf-8")
        rc, out, _ = run_cli("relocate", str(tmp), "--target", str(V11), "--write")
        self.assertEqual(rc, 0)
        self.assertIn("已回写", out)
        after = json.loads(tmp.read_text(encoding="utf-8"))
        self.assertEqual(after["target"]["sha256"], "", "换了版本后旧哈希必须清空")
        rc2, out2, _ = run_cli("check", str(tmp), "--target", str(V11), "--ignore-hash")
        self.assertEqual(rc2, 0, f"回写后仍有问题:\n{out2}")

    def test_apply_changes_only_target_bytes(self):
        tmp = Path(tempfile.mkdtemp()) / "patched.so"
        rc, out, _ = run_cli("apply", str(SPEC), "--target", str(V11), "--out", str(tmp))
        self.assertEqual(rc, 0)
        a, b = V11.read_bytes(), tmp.read_bytes()
        self.assertEqual(len(a), len(b), "补丁必须原地改字节，长度不变")
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        self.assertEqual(len(diff), 2, f"改动字节数应为 2，实为 {len(diff)}: {diff}")
        self.assertIn("全部就位", out)

    def test_sarif_and_github_emitted(self):
        tmp = Path(tempfile.mkdtemp())
        rc, out, _ = self.check(V11, "--sarif", str(tmp / "r.sarif"), "--github")
        self.assertEqual(rc, 1)
        sarif = json.loads((tmp / "r.sarif").read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2, "两条 drifted 都该进 SARIF")
        self.assertIn("::warning", out)

PE_DIR = CORPUS / "win"
PE_SPEC = PE_DIR / "minicheck-pe.spec.json"
PE_W11 = PE_DIR / "w11-gcc-O2.dll"


@unittest.skipUnless(PE_SPEC.is_file() and PE_W11.is_file(),
                     "PE 语料缺失（在 A-line/corpus/win 跑 build.sh）")
class RvaAnnotation(unittest.TestCase):
    """JUnit / SARIF 必须带出 RVA，否则 Windows 用户在 CI 报告里只看到文件偏移，
    还得回去查节表——坐标系问题等于没解决。

    反过来的那条同样要钉住：ELF 目标绝不能出现 RVA，把偏移伪装成 RVA 比不给更糟。
    """

    def test_pe_junit_carries_rva(self):
        tmp = Path(tempfile.mkdtemp())
        rc, out, _ = run_cli("check", str(PE_SPEC), "--target", str(PE_W11),
                             "--ignore-hash", "--junit", str(tmp / "p.xml"))
        self.assertEqual(rc, 1)
        xml = (tmp / "p.xml").read_text(encoding="utf-8")
        # 文件偏移 0x9f4 在 .text 里对应 RVA 0x13f4
        self.assertIn("rva 0x13f4", xml, "JUnit 没带 RVA，Windows 用户看不到反汇编器上的地址")
        self.assertIn("0x9f4", xml)

    def test_pe_sarif_carries_rva(self):
        tmp = Path(tempfile.mkdtemp())
        rc, out, _ = run_cli("check", str(PE_SPEC), "--target", str(PE_W11),
                             "--ignore-hash", "--sarif", str(tmp / "p.sarif"))
        self.assertEqual(rc, 1)
        sarif = json.loads((tmp / "p.sarif").read_text(encoding="utf-8"))
        props = sarif["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["offset"], 0x9F4)
        self.assertEqual(props["rva"], 0x13F4)

    def test_elf_never_gets_rva(self):
        tmp = Path(tempfile.mkdtemp())
        rc, out, _ = run_cli("check", str(SPEC), "--target", str(V11),
                             "--ignore-hash", "--junit", str(tmp / "e.xml"),
                             "--sarif", str(tmp / "e.sarif"))
        self.assertEqual(rc, 1)
        self.assertNotIn("rva", (tmp / "e.xml").read_text(encoding="utf-8"),
                         "ELF 目标不该出现 RVA —— 那是把文件偏移伪装成虚拟地址")
        sarif = json.loads((tmp / "e.sarif").read_text(encoding="utf-8"))
        self.assertEqual([r["properties"]["rva"] for r in sarif["runs"][0]["results"]],
                         [None, None])

    def test_rva_annotation_does_not_change_verdict(self):
        """坐标标注只加字段，不许动判定：这是整个红线的延伸。"""
        sp_engine = engine.load_patchspec()
        sp = engine.Spec(PE_SPEC, sp_engine)
        data = PE_W11.read_bytes()
        rep = sp.check(data, ignore_hash=True)
        rc_before = engine.resolve_exit(rep)
        rep2 = report.annotate_rva(rep, sp_engine, data)
        self.assertEqual(engine.resolve_exit(rep2), rc_before, "标 RVA 不许改退出码")
        self.assertEqual(rep2["counts"], rep["counts"], "标 RVA 不许改计数")
        self.assertEqual([r["status"] for r in rep2["patches"]],
                         [r["status"] for r in rep["patches"]], "标 RVA 不许改判定")

    def test_junit_parent_dir_created(self):
        """报告目录不存在时必须自己建，不能静默不写。

        这条是 CI 里真实踩过的坑：`out/` 没被创建，`--junit` 什么都没写也不报错，
        下一步去读一个不存在的文件才炸——错误被推到了离原因最远的地方。
        """
        import subprocess, tempfile, sys as _sys
        from pathlib import Path as _P
        with tempfile.TemporaryDirectory() as td:
            dest = _P(td) / "deep" / "nested" / "junit.xml"
            r = subprocess.run(
                [_sys.executable, "-m", "patcheck", "check", str(SPEC),
                 "--target", str(V1), "--ignore-hash", "--junit", str(dest)],
                cwd=str(ROOT), capture_output=True, text=True,
                env={**_os.environ, "PYTHONPATH": str(ROOT / "src")})
            self.assertTrue(dest.is_file(), f"报告没落盘；stderr={r.stderr[-300:]}")
            self.assertGreater(dest.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
