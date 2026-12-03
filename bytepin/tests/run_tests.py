#!/usr/bin/env python3
"""bytepin 自测：造两版假二进制，验证 ok / drifted / lost / ambiguous 四种判定。

跑法：python3 tests/run_tests.py
"""
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
TMP = HERE / "_tmp"

SITE_JNZ = bytes.fromhex("0f85c8010000")      # 6 字节，条件跳转
SITE_EPI = bytes.fromhex("5dc390909090")       # 6 字节，收尾
SITE_CALL = bytes.fromhex("e8123400004c89e7")  # 8 字节，校验调用


def filler(n, seed=13, mul=7):
    return bytes(((i * mul) + seed) & 0xFF for i in range(n))


def place(buf, off, blob):
    buf[off:off + len(blob)] = blob


def build():
    TMP.mkdir(exist_ok=True)
    v1 = bytearray(filler(4096))
    place(v1, 0x100, SITE_JNZ)
    place(v1, 0x300, SITE_EPI)
    place(v1, 0x800, SITE_CALL)
    (TMP / "libfoo-v1.bin").write_bytes(bytes(v1))

    # v2：开头插入 0x200 字节 -> 所有站点整体后移；CALL 站点首字节被改 -> lost
    SHIFT = 0x200
    v2 = bytearray(filler(0x80) + filler(SHIFT, seed=99, mul=3) + filler(4096 - 0x80))
    place(v2, 0x100 + SHIFT, SITE_JNZ)
    place(v2, 0x300 + SHIFT, SITE_EPI)
    place(v2, 0x800 + SHIFT, b"\xe9" + SITE_CALL[1:])      # 改了 opcode
    place(v2, 0x700, SITE_EPI)                              # 复制一份，制造歧义
    (TMP / "libfoo-v2.bin").write_bytes(bytes(v2))

    spec = {
        "target": "libfoo.so",
        "patches": [
            {"id": "jnz-to-nop", "expect": 0x100,
             "old": "0f 85 ?? ?? ?? ??", "new": "90 90 90 90 90 90",
             "note": "把校验前的条件跳转抹平"},
            {"id": "epilogue", "expect": 0x300,
             "old": "5d c3 90 90 90 90", "new": "5d c3 90 90 90 90",
             "note": "仅校验定位，不改字节"},
            {"id": "verify-call", "expect": 0x800,
             "old": "e8 12 34 00 00 4c 89 e7", "new": "90 90 90 90 90 4c 89 e7",
             "note": "抹掉校验调用"},
        ],
    }
    (TMP / "libfoo.spec.json").write_text(json.dumps(spec, ensure_ascii=False, indent=2),
                                          encoding="utf-8")
    return TMP / "libfoo.spec.json", TMP / "libfoo-v1.bin", TMP / "libfoo-v2.bin"


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "bytepin.py"), *args],
                          capture_output=True, text=True)


def main():
    spec, v1, v2 = build()
    failures = []

    # 1. 基准版本应当全部 ok
    r = run(str(spec), "--target", str(v1), "--json")
    base = {x["id"]: x for x in json.loads(r.stdout)["results"]}
    for pid, want in (("jnz-to-nop", "ok"), ("epilogue", "ok"), ("verify-call", "ok")):
        ok = base[pid]["status"] == want
        print(f"[{'PASS' if ok else 'FAIL'}] v1 {pid} -> {base[pid]['status']} (want {want})")
        if not ok:
            failures.append(f"v1 {pid}")

    # 2. v2 应当：jnz 漂移 +0x200，epilogue 歧义，verify-call 丢失
    r = run(str(spec), "--target", str(v2), "--json")
    v2r = {x["id"]: x for x in json.loads(r.stdout)["results"]}
    checks = [
        ("jnz-to-nop", "drifted", 0x200),
        ("epilogue", "ambiguous", None),
        ("verify-call", "lost", None),
    ]
    for pid, want, delta in checks:
        got = v2r[pid]
        ok = got["status"] == want and (delta is None or got.get("delta") == delta)
        detail = got["status"]
        if got["status"] == "drifted":
            detail += f" delta={got['delta']:+#x}"
        if got["status"] == "ambiguous":
            detail += f" hits={len(got['hits'])}"
        print(f"[{'PASS' if ok else 'FAIL'}] v2 {pid} -> {detail} (want {want}"
              + (f" {delta:+#x}" if delta else "") + ")")
        if not ok:
            failures.append(f"v2 {pid}")

    # 3. 退出码：有 lost/ambiguous 必须非零
    ok = r.returncode == 1
    print(f"[{'PASS' if ok else 'FAIL'}] exit code on dirty target = {r.returncode} (want 1)")
    if not ok:
        failures.append("exit code")

    # 4. --apply 只落地可定位补丁，并真的写对字节
    out = TMP / "libfoo-v2.patched.bin"
    r = run(str(spec), "--target", str(v2), "--apply", str(out))
    blob = out.read_bytes()
    want_off = 0x100 + 0x200
    ok = blob[want_off:want_off + 6] == b"\x90" * 6
    print(f"[{'PASS' if ok else 'FAIL'}] apply wrote NOPs at 0x{want_off:x}")
    if not ok:
        failures.append("apply bytes")
    ok = blob[0x300 + 0x200:0x300 + 0x200 + 6] == SITE_EPI
    print(f"[{'PASS' if ok else 'FAIL'}] ambiguous patch left untouched")
    if not ok:
        failures.append("apply skip ambiguous")
    ok = len(blob) == len(v2.read_bytes())
    print(f"[{'PASS' if ok else 'FAIL'}] output size preserved ({len(blob)})")
    if not ok:
        failures.append("size")

    print()
    if failures:
        print(f"FAILED: {', '.join(failures)}")
        return 1
    print(f"all checks passed ({TMP})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
