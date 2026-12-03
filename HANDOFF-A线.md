# A 线交接文档 — patch-as-test（补丁表作为可执行规范）

> 写于 2026-12-04。给下一个会话接手用。**所有结论都附可复现命令**，标「未验证」的别当成结论。

---

## 0. 一句话定位

把「文件偏移 + 旧字节 + 新字节」的补丁表变成**能进 CI 的回归测试**：私有二进制一升级，
自动判定每条补丁是 `ok / drifted / ambiguous / applied / lost`，偏移漂移就重新定位并给 delta，
签名消失就报警——不用人肉重打补丁。

差异化（未查重，见 §7）：radare2 diff / Diaphora / BinDiff 做的是**一次性二进制比对**，
没有「补丁表存成 spec 进 CI、每次升级自动回归」这一层。

---

## 1. 目录与职责（当前真实状态）

| 路径 | 是什么 | 状态 |
|---|---|---|
| `patchspec/patchspec.py` | **唯一内核**：解析 spec、通配字节定位、五态判定、apply | 11 自测全绿，接口已冻结 |
| `patchspec/specs/example.spec.json` | 合成夹具示例 | 可用 |
| `bytepin/bytepin.py` | 独立实现，**留作对拍基准，别删** | 10 项对拍全过 |
| `patcheck/src/patcheck/` | **出口层**：JUnit / GitHub 注解 / SARIF / relocate | 判定委托 patchspec，无独立引擎 ✅ |
| `A-line/corpus/` | **真实 aarch64 ELF 语料**（gcc 13.3 / clang 18.1 编译产物） | 实测通过，见 §3 |

硬约束（已落实，勿破坏）：**判定语义只有一处实现**。`patcheck/src/patcheck/engine.py` 用
`importlib` 加载 `patchspec.py`，缺接口直接 refuse。三份内核已收敛成一份。

---

## 2. 内核语义（冻结，改先提）

spec 字段：`id / old / new / expect(可选，别名 offset_hint) / before / after(可选，别名 context.pre/post)`

- `old` 支持通配：`0f 85 ?? ?? ?? ??`（`?` / `??` 都是通配，`new` 不允许通配）
- `old` 与 `new` **必须等长**（二进制原地改字节，变长会让后续偏移整体位移）
- 五态：

| status | 含义 | 是否可自动 apply | 退出码 |
|---|---|---|---|
| `ok` | 命中唯一，偏移 == expect（或未给 expect） | 是 | 0 |
| `drifted` | 命中唯一，偏移变了，附 `delta` | 是（`--strict` 时只报） | 1 |
| `ambiguous` | 多处命中 | **永不**，只报 nearest | 1 |
| `applied` | old 不在、new 在 | 跳过（已是目标态） | 0 |
| `lost` | old 与 new 都不在 | 否，需重定位 | 2 |
| （版本门） | target sha256 ≠ spec 期望 | — | 3 |

两条定死的决定：
1. **drifted 是交付物，默认应用**；`--strict-drift` 才只报不应用。
2. **ambiguous 永不自动应用**，哪怕 `expect` 恰好落在命中集里，也只报 `nearest`。
   二进制补丁最贵的错误是「猜错位置还写进去」。

---

## 3. 真实语料实测结果（这是本线最硬的证据）

语料在 `A-line/corpus/`，源码 `minicheck.c`，真实编译产物，**aarch64 ELF64**，非合成字节。

```bash
cd A-line/corpus && bash build.sh          # 重建全部版本
```

四个「版本」：`v1-gcc-O2`(基线 69320B) / `v2-gcc-O0` / `v2b-gcc-O1` / `v3-clang-O2` /
`v11-gcc-O2`(**同编译器同 -O2，仅源码新增一段逻辑** —— 最真实的库升级形态)。

spec：`A-line/corpus/minicheck.spec.json`，两条补丁，字节按小端还原（objdump 打印的是小端字，文件里要反过来）：

| 补丁 | 语义 | v1 偏移 |
|---|---|---|
| `clamp-4096-to-8192` | `cmp w1,#0x1,lsl#12` → `#0x2`（上限 4096→8192） | 0x5b4 |
| `verify-minlen-8-to-4` | `cmp w1,#0x7` → `#0x3`（最小长度 8→4） | 0x614 |

实测矩阵（**已验证**）：

```bash
cd A-line/corpus
python3 ../../patchspec/patchspec.py check minicheck.spec.json --target v1-gcc-O2.so    # ok x2,  rc=0
python3 ../../patchspec/patchspec.py check minicheck.spec.json --target v11-gcc-O2.so --ignore-hash  # drifted x2 (+48), rc=1
python3 ../../patchspec/patchspec.py apply minicheck.spec.json --target v11-gcc-O2.so --out /tmp/p.so
```

| 目标 | 结果 | 结论 |
|---|---|---|
| `v1-gcc-O2` | `ok ×2`，rc=0 | 基线自洽 |
| `v11-gcc-O2`（同 -O2，源码小改） | `drifted ×2`，delta **+48** | **核心场景成立**：升级后偏移漂移、字节仍在，自动重定位 |
| `v2b-gcc-O1`（换优化级别） | `drifted ×2`(+136/+140)，1 条 lost | 语义部分存活 |
| `v3-clang-O2`（换编译器） | `drifted ×1`，2 条 lost | 跨编译器签名大面积失效 |
| `v2-gcc-O0` | 3 条全 `lost` | **-O0 是范式切换**：直接改字节的位置彻底消失 |

**apply 闭环已验证**：对 `v11` 应用后长度不变（69360B），文件里只有 2 处字节变化——
`0x5e5: 04→08`、`0x645: 1c→0c`，正是两条补丁要改的立即数字节。回读校验 2/2 就位。

这条结论对未来产品方向很重要：**补丁存活率取决于「同编译器 + 同优化级别 + 小改源码」，
换编译器/换 -O 不是漂移而是重写**。README 别把「跨编译器也能救」写成卖点，那是假的。

---

## 4. 已复现的缺陷（下一个会话必须先修，按严重度排）

### P0 — JUnit 把 drifted 记成通过，CI 全绿
`patcheck/src/patcheck/report.py:76` 明确「JUnit 里仍不记 failure」。
实测 `--strict-drift` 下依然 `failures="0"`、`<failure>` 节点数 0。
→ **桩项目最要紧的出口层失效**：CI 会放行漂移的补丁。

```bash
cd patcheck
PYTHONPATH=src python3 -m patcheck check ../A-line/corpus/minicheck.spec.json \
  --target ../A-line/corpus/v11-gcc-O2.so --strict-drift --junit /tmp/j2.xml
grep -o 'failures="[0-9]*"' /tmp/j2.xml   # 现状 failures="0"
```

### P0 — CLI 自报退出码与实际不符
同一条命令打印 `summary drifted=2 exit 3`，真实 `rc=4`。自检/CI 脚本按 stdout 判会错。

### P1 — 版本门（hash 不符）掩盖补丁存活信息
`exit_code()` 一旦 `hash_ok=False` 就返回 3，把 `drifted/lost` 计数全吞掉。
用户看到「版本不符」却看不到「哪条补丁还活着」——这正是升级时最想知道的信息。
建议：hash 不符单独一档（如 4），不改写 `counts`，报告里两行都给。

### P1 — 空补丁（`old == new`）静默通过
原 spec 里 `sum-loop-ldrb-amib` 就是 `old==new` 的无操作补丁，`load_spec` 不拦。
应 lint 时报错：apply 时白扫一遍还占一个 `ok` 名额。**我已从 spec 里删掉了这条。**

### P2 — 短签名误匹配率未量化
2 字节签名在真实 ELF 里命中数实测：`52800000`（`mov w0,#0`）在 6.9 万字节文件里命中 **5 处**；
`38606881` 命中 1 处。→ 短签名必须配 `before/after` 上下文，README 要写清门槛。

---

## 5. 下一个会话的开工顺序

1. 修 §4 的 P0 两条（JUnit failure 映射 + 退出码一致），补测试。
2. 修 P1 版本门分层，保留 counts。
3. 用 `A-line/corpus/` 当**回归语料**跑进 CI（三个版本 + v11 作为升级演练）。
4. 扩语料：至少一个真有版本迭代的开源项目（如 liblzma / zlib 相邻 tag），验证真 PE/ELF。
5. README：痛点论证 + §3 的真实数字（特别是「-O0 换 -O2 = lost 而非 drifted」这种诚实结论）。

**已知未验证**：真实 PE（Windows）、>10MB 大文件性能、多补丁共享签名的扫描开销、
`ambiguous` 自动消歧的可行性。别在这些地方写结论。

---

## 6. 命令速查

```bash
# 内核自测
cd patchspec && python3 -m unittest discover -s tests      # 11 tests OK

# 对拍基准（独立实现，勿删）
cd bytepin && python3 tests/run_tests.py                    # all checks passed

# 出口层（无独立引擎，判定全委托 patchspec）
cd patcheck && PYTHONPATH=src python3 -m patcheck check SPEC --target BIN [--junit out.xml] [--strict-drift]

# 真实语料重建
cd A-line/corpus && bash build.sh
```

退出码约定：0 全 ok/applied · 1 drifted/ambiguous · 2 lost · 3 版本不符。
（注意当前实现与上表在版本门和 JUnit 上有偏差，见 §4。）

---

## 7. 需要谁补什么

- **查重（成员1 原任务，仍未完成）**：GitHub / npm / PyPI 搜「patch as spec / binary patch regression CI」，
  确认 `patchspec` / `bytepin` / `patcheck` 三个名字有没有被占；对照 Diaphora / BinDiff / YARA / bsdiff。
  **目前没有任何查重数据，README 别写「没有竞品」。**
- **出口层（成员3）**：JUnit/SARIF 修正后，跑真实语料验证。
- **语料**：本线已给出可复现的真实 ELF 语料与矩阵，后续扩到真开源项目版本 tag。
