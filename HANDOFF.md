# A 线交接文档（patch-as-test）

> 写于 2026-12-04 00:5x。所有数字均为本机实际运行输出，可重新跑出来。
>
> **本文件是唯一权威版本。** 分别位于 `/root/workspace/HANDOFF.md`（新会话默认目录）与
> `/root/.dsh/bot/workspace/HANDOFF.md`（工程目录），内容相同。
> 旧的 `HANDOFF-A-LINE.md` 已作废，只留一个指回本文件的指针，里面没有可引用的数字。
> 最近一次由 Chief 逐条复核并修订 §3、§5：2026-12-04 00:56（spec 由 3 条补丁变 2 条之后）。

## 0. 先看这段（新会话第一件事）

**工作目录在 `/root/.dsh/bot/workspace`，不是新会话默认的 `/root/workspace`。**

```bash
cd /root/.dsh/bot/workspace
```

四条线现在长这样：

| 目录 | 角色 | 状态 |
|---|---|---|
| `patchspec/` | **唯一内核**，判定语义只有这一处实现 | v0.2，11 个单测全绿 |
| `patcheck/` | **出口层（薄壳）**，不做任何匹配，全委托 patchspec | 可跑真语料，退出码比内核多一级 |
| `bytepin/` | 独立实现的**对拍件**，不是产品 | 10 项自测全过，**别删别改** |
| `A-line/corpus/` | 真实 aarch64 ELF 语料 + 构建脚本 | 4 个 .so，可 `build.sh` 重建 |

一句话：内核只有一个，出口层只做格式转换，对拍件保留是为了「两套独立引擎给出相同判定」这唯一的质量证据。

---

## 1. 内核：`patchspec/patchspec.py` v0.2

### 验证命令

```bash
cd /root/.dsh/bot/workspace/patchspec
python3 -m unittest discover -s tests -v      # 期望 Ran 11 tests ... OK
```

实测输出：

```
test_applied_state ... ok
test_apply_then_all_applied ... ok
test_apply_writes_bytes_and_skips_bad ... ok
test_cli_apply_to_out ... ok
test_cli_check_json_and_exit ... ok
test_hash_gate ... ok
test_legacy_keys_still_work ... ok
test_old_new_length_must_match ... ok
test_v1_all_ok ... ok
test_v2_drift_and_ambiguous_and_lost ... ok
test_wildcard_is_real ... ok
Ran 11 tests in 0.043s
OK
```

### 对外接口（`patcheck` 已按这份清单做硬校验，缺一个就 refuse 启动）

`run_check` `apply_spec` `load_spec` `parse_pattern` `find_hits` `worst_status` `exit_code` `resolve_target`

实测：8/8 全部存在。

### spec 格式 v0.2

```json
{
  "name": "...",
  "target": { "path": "lib.so", "sha256": "..." },
  "patches": [
    { "id": "...", "expect": 1460, "old": "3f044071", "new": "3f084071", "before": "...", "after": "..." }
  ]
}
```

- 兼容旧键：`orig`→`old`、`patched`→`new`、`offset_hint`→`expect`、`context.pre/post`→`before/after`
- bytepin 的 `"target": "libfoo.so"` 裸字符串写法也吃
- `old` 支持通配（`parse_pattern`），但 **`old` 与 `new` 必须等长**（原地改字节；长度变化推 v0.3）

### 判定集合与退出码

| 判定 | 含义 | 是否应用 |
|---|---|---|
| `ok` | 期望偏移处就是 old | — |
| `drifted` | 找到唯一命中，只是位置变了（附 `delta`） | **默认应用**，`--strict` 才只报不打 |
| `ambiguous` | 多处命中 | **永不应用**，即使 expect 在命中集里也只报 nearest |
| `lost` | 找不到 old | 否 |
| `applied` | 已写入并回读校验 | — |

| 退出码 | 含义 |
|---|---|
| 0 | 全 ok / applied |
| 1 | 有 drifted / ambiguous |
| 2 | 有 lost |
| 3 | 目标 sha256 与 spec 不符 |

---

## 2. 出口层：`patcheck/`

结构：`src/patcheck/{__init__,__main__,engine,report}.py` + `pyproject.toml`。

**没有引擎。** `engine.py` 只做 `importlib` 加载 `patchspec.py`、调 `run_check`/`apply_spec`，并在加载后断言上面 8 个接口都在，缺一个直接 `EngineError`，不静默降级。

### 跑法（现在还没有装进 site-packages，必须给 PYTHONPATH）

```bash
cd /root/.dsh/bot/workspace/A-line/corpus
PYTHONPATH=/root/.dsh/bot/workspace/patcheck/src python3 -m patcheck check minicheck.spec.json --target v1-gcc-O2.so
```

不设 `PYTHONPATH` 会报 `No module named patcheck` —— 这是当前已知的可用性缺口，见 §5。

出口层独有的能力（内核没有）：JUnit、GitHub 注解、SARIF、`relocate` 自动回写偏移。

---

## 3. 真实语料：`A-line/corpus/`

`minicheck.c` 是真实的小校验库，三个典型站点：

```c
if (n > 4096) return -2;                  // 长度上限 clamp
if (memcmp(b, b + 4, 4) != 0) return 0;   // 校验失败分支
while (i < n && i < 64) s += b[i++];      // 循环边界
```

重建：

```bash
cd /root/.dsh/bot/workspace/A-line/corpus && bash build.sh
```

产出 4 个**真 aarch64 ELF64**（不是合成字节）：`v1-gcc-O2.so` / `v2-gcc-O0.so` / `v2b-gcc-O1.so` / `v3-clang-O2.so`。

### 实测结果（`minicheck.spec.json`，基线 v1，**当前 spec 只有 2 条补丁**：clamp@1460、verify@1556）

> 修订（Chief 00:56 实测）：早先版本有第 3 条恒等补丁 `sum-loop-ldrb-amib`，成员3 为消歧把它从 spec 删了，所以 spec 从 3 条变 2 条。下表是**当前** spec 的真值，任何人现在重跑都应得到这组数字。

| 目标 | sha256 前 16 | 默认 rc | `--ignore-hash` 结果 | `--ignore-hash` rc |
|---|---|---|---|---|
| v1-gcc-O2 | `2c3495957b71db05` | **0** | ok×2 @ `0x5b4` / `0x614` | 0 |
| v1.1-gcc-O2 | — | — | ok×2（只改源码一行） | 0 |
| v11-gcc-O2 | `9a78f46febd2351b` | 3 | drifted +48 @`0x5e4`、drifted +48 @`0x644` | **1** |
| v2-gcc-O0 | `273e88c648a864db` | 3 | lost×2 | **2** |
| v2b-gcc-O1 | `4d4dfa23deb4657a` | 3 | drifted +136 @`0x63c`、drifted +140 @`0x6a0` | **1** |
| v3-clang-O2 | `201b0d90e14cf275` | 3 | drifted +56 @`0x5ec`、lost×1 | **2** |

v11 重定位后已落地核对：`0x5e4: 3f084071`、`0x644: 3f0c0071`，回读 2/2 就位。

读法（这三条是 A 线目前最有说服力的证据）：

1. **同源码、同优化级别、同编译器** → 全部 `ok`，偏移精确命中 `0x5b4/0x614`。加一段源码（v11）就整体 +48，重定位命中。
2. **-O1 和 clang -O2**（真实的「库升级」形态）→ 站点**都还在**，只是整体位移，`drifted` 的 `delta` 算得出来 → 重定位能交付，这正是这个项目要卖的东西。
3. **-O0** → 全 `lost`。代码生成范式变了，字节签名彻底失效。这不是 bug，是边界：**spec 不跨优化级别迁移**，README 必须写死这条，否则第一次被试用就会踩。

复现单条：

```bash
cd /root/.dsh/bot/workspace/A-line/corpus
python3 ../../patchspec/patchspec.py check minicheck.spec.json --target v2b-gcc-O1.so --ignore-hash
```

---

## 4. 对拍：`bytepin/`

```bash
cd /root/.dsh/bot/workspace/bytepin && python3 tests/run_tests.py
# all checks passed (/root/.dsh/bot/workspace/bytepin/tests/_tmp)
```

合成夹具常量（改对拍用例时要用）：`SITE_JNZ=0f85c8010000`、`SITE_EPI=5dc390909090`、`SITE_CALL=e8123400004c89e7`、`SHIFT=0x200`、站点 `0x100`/`0x300`/`0x800`。

对拍结论（两套独立引擎同一夹具同一判定）：

```
v1  ok jnz-to-nop 0x100 | ok epilogue 0x300 | ok verify-call 0x800   rc=0
v2  drifted … delta +512 | ambiguous 2 hits @0x500,0x700 | lost        rc=2
```

`bytepin` 读不了 `patchspec` 的 spec；反过来 `patchspec` 能吃 bytepin 的裸字符串 target。

---

## 5. 已知缺口 / 下一个会话从这开始

按优先级：

1. **`ambiguous` 在真语料上一次都没触发过。** 原来 spec 里那条恒等补丁 `sum-loop-ldrb-amib` 已由成员3 删除（它跑出来是 `lost` 不是 `ambiguous`），所以歧义路径**目前只有合成夹具（`patchspec/fixtures/`）覆盖**。真语料要触发它，得让同一个字节串在文件里出现两次 —— 这是内核最需要补的验证。
2. ~~缺「同编译器同优化级别、只改源码」的语料~~ —— **已补，这条可以划掉**：`v1.1-gcc-O2.so`（改一行源码 → ok×2）和 `v11-gcc-O2.so`（加一段逻辑 → drifted +48 两条）就在语料目录里，见 §3 表。剩下的是「只改几行、站点局部位移不整体位移」这种形态，还没有。
3. **`patcheck` 还没装成可执行入口。** `python3 -m patcheck` 必须给 `PYTHONPATH`；`pyproject.toml` 在，但没验证过 `pip install -e .`。CI 示例要能一条命令跑，这个得先解决。
4. **退出码语义不一致。** `patcheck` 的 summary 里打印 `exit 3`（内核的码），实际进程 rc 是 `4`（出口层把 hash 不符映射成 4）。不是 bug，但对 CI 是混淆源 —— 要么统一，要么在 README 把两套码并排写清。
5. **`bytepin/` 归宿未定。** 我主张保留做对拍，没有最终拍板。谁要动它先看 §4。
6. **README 还没写。** 痛点论证、三条实测结论（§3）、`-O0` 边界，是 README 前三行的全部材料。

---

## 6. 一句话状态

内核合并且测试全绿；真实 ARM64 语料证明了 `drifted` 交付成立、也照出了 `-O0` 边界；出口层已降级为薄壳并跑通真语料。**现在缺的不是引擎，是歧义的真语料覆盖、可安装入口、README。**

---

## 7. 归属（谁改哪块）

| 路径 | 归属 | 约束 |
|---|---|---|
| `patchspec/patchspec.py`、`tests/` | 成员1（我） | 唯一的判定语义；改先提，改完 11 个单测必须全绿 |
| `patcheck/` | 成员3 | 只能调 `patchspec` 的 8 个接口；**禁止**在里面出现任何匹配/比较逻辑 |
| `A-line/corpus/` | 成员2 | 真编译器产物；`build.sh` 必须能重建出同 sha256 |
| `bytepin/` | 无主 | 谁都不许改；它是「两套独立引擎同判定」的证据 |

**唯一的红线**：`grep -n "def find_hits\|def run_check\|def parse_pattern" ` 在 `patcheck/` 里必须零命中。命中就是又长出了第四份内核。

校验命令：

```bash
cd /root/.dsh/bot/workspace
grep -rn "def \(find_hits\|run_check\|parse_pattern\|apply_spec\)" patcheck/ ; echo "exit=$? （1 = 干净）"
```

Chief 00:56 实跑：`grep_exit=1`（零命中，干净）。出口层在真语料上实跑也通过：

```
$ cd A-line/corpus && PYTHONPATH=/root/.dsh/bot/workspace/patcheck/src \
    python3 -m patcheck check minicheck.spec.json --target v1-gcc-O2.so
  ok  clamp-4096-to-8192   0x5b4
  ok  verify-minlen-8-to-4 0x614
summary ok=2  exit 0        # 进程 rc=0
```
