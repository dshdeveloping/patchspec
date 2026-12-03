# patchspec — 把补丁表变成可执行的回归测试


你维护一组打在二进制上的补丁（私有 so、定制固件、打了 mod 的游戏、企业客户端）。
上游发新版本，你的补丁表里每一处「偏移 + 原字节 + 新字节」都得人工重验一遍：
偏移改了没有？那几行字节还在不在？改错了会不会写到别的函数里？

`patchspec` 把这张表变成能进 CI 的 spec：每条补丁带一段**字节签名**，
升级后自动判定它是原位命中、漂移到了别处（并算出 delta）、还是彻底失效。

```
$ python3 patchspec/patchspec.py check mylib.spec.json --target mylib-v2.so

spec: mylib  target sha256: 9a78f46febd2351b
  drifted   clamp-4096-to-8192   0x5e4   delta +48
  drifted   verify-minlen-8-to-4 0x644   delta +48
summary ok=0 drifted=2 ambiguous=0 applied=0 lost=0      rc=1
```

## 它判定四种状态

| 状态 | 含义 | 是否应用 | 退出码 |
|---|---|---|---|
| `ok` | 期望偏移处就是原字节 | — | 0 |
| `drifted` | 原字节还在，位置移动了（报告 delta） | 默认应用，`--strict` 只报不打 | 1 |
| `ambiguous` | 多处命中 | **永不应用** | 1 |
| `lost` | 原字节找不到，签名失效 | 否 | 2 |
| （版本门） | 目标 sha256 与 spec 记录不符 | — | 3 |

`ambiguous` 永不被自动消歧，理由很实际：二进制补丁最贵的错误不是「没打上」，
是「猜错位置还写进去了」。

**版本门的 3 不吞判定。** `rc=3` 只说明「目标不是 spec 记录的那个版本」，
不说明补丁死活——升级时最该看的就是后者。所以：

- JSON 里始终带 `gate_hit` 和 `patch_exit_code`（「不计版本门时本应返回的码」），
  CI 可以据此把「版本不符」和「补丁全丢」分开处理；
- 版本门命中时 CLI 往 stderr 打每条补丁的判定，例如
  `[版本门] 补丁判定分级: drifted=2 lost=0`，以及 `若不计版本门，退出码应为 1`。

## lint：拒绝假绿

`patchspec lint spec.json` 只读 spec、不碰目标文件。`check` / `apply` 也会先过一遍，
error 级直接拒绝执行（`rc=2`）——因为有些 spec 的错会产出「全绿但什么都没改」。

| 级别 | 规则 | 为什么 |
|---|---|---|
| error | `old == new` | 空操作补丁，打上去零字节变化，CI 绿得毫无意义 |
| error | 补丁 `id` 重复 | 报告里无法区分两条 |
| warn | 签名 < 4 字节且无 `before`/`after` | 真实二进制里必然多命中，见上面的 nop 12 处 |
| warn | `before` 上下文 < 2 字节 | 消歧作用有限 |

`old` 带通配（`??`）时不算空操作：被通配的字节确实会被 `new` 覆盖。

## 真实边界（先看这段，别把它当全自动）

在真实 aarch64 ELF 上实测（gcc 13.3 / clang 18.1，同一份源码编出多个"版本"）：

| 变化 | 结果 | 退出码 |
|---|---|---|
| 同编译器同优化级别，只改几行源码 | `ok` | 0 |
| 同编译器同 -O2，源码加一段逻辑 | `drifted +48` ×2 | 1 |
| 优化级别 -O2 → -O1 | `drifted +136 / +140` | 1 |
| 优化级别 -O2 → -O0 | **`lost` ×2** | 2 |
| 换编译器 gcc → clang（同 -O2） | `drifted +56`、**`lost` ×1** | 2 |

**结论：这套东西救的是「同一编译器、同一优化级别、代码正常演进」的升级。
换编译器或换优化级别是重写代码生成，签名会碎——那不是漂移，不要指望它救。**

短签名必须配上下文：`1f2003d5`（`nop`）在一个 69,320 字节的真实 so 里命中 **12 处**，
`fd7bbfa9`（`stp x29,x30` 函数序言）命中 2 处 —— 裸签名不可用，`before`/`after` 上下文和
`expect` 就近消歧是必需的。

**2 字节签名为什么不行（实测，不是保守）**：在同一个真实 so（69,320 字节）里随机抽
3,000 个 2 字节串，平均只命中 0.05 处，**恰好命中一处的比例仅 0.7%** —— 也就是说
「2 字节签名报 `ok`」这件事本身不携带信息，它可能落在任意一个无关位置。
巧合的是，本项目的两条真实补丁用 2 字节前缀（`3f04`、`3f1c`）试跑时，落点与完整 4 字节
签名完全一致（`0x5b4`/`0x614`），但那是**运气**，不能当成规则。
4 字节签名在 69 KB 里的随机期望命中是 `1.6e-05` 处，这才是 `ok` 有意义的下限。

歧义与消歧都有真实语料覆盖（`A-line/corpus/minicheck-ambig.spec.json`，两条 `old` 字节完全相同）：

| 补丁 | v1 | v11（+48） |
|---|---|---|
| `nop` 无上下文 | `ambiguous`（12 处） | `ambiguous`（12 处） |
| 同字节 + 前后各 8 字节上下文 | `ok` @`0x54c` | `drifted +48` @`0x57c` |

`apply` 实测：歧义那条被跳过（`跳过: nop-no-context-ambiguous(ambiguous)`），全文件只有
`0x57c–0x57f` 四个字节变化，长度不变。`expect` 落在命中集里也不放宽——歧义只报 nearest。

### 字节序坑（最容易白丢一条补丁的地方）

从 objdump / IDA 抄出来的 `7140043f` 是**指令字**，写进文件要按小端倒过来变成 `3f044071`。
抄反了 `check` 只报 `lost`，和「签名真失效」长得一模一样，混在升级报告里根本看不出来。

实测（同一个 so，69,320 字节）：`52800000`（`mov w0,#0` 的字面值）**0 处**，
`00008052`（它在文件里的真实字节）**5 处**。两个都「对」，取决于你写的是哪一侧。

### 上下文比裸字节更抗优化级别变化——但 `drifted` 仍然要人看

同一段 4+4 字节上下文在 `-O0` 下也命中了（`c0035fd6 | 1f2003d5 | 3f2303d5`），
带上下文的补丁在 `-O0` 上 `drifted +144` 回来了，而裸 `nop` 全是 `lost`。所以
**短签名宁可多写 4~8 字节上下文**。

但这只是 8 字节的弱锚：命中同一段边界序列**不等于**命中同一个函数。
`drifted` 是「找到一处长得像的」，不是「确认就是它」——应用前仍要人核对反汇编。

## spec 格式

```json
{
  "name": "mylib-fixes",
  "target": { "path": "mylib.so", "sha256": "2c34..." },
  "patches": [
    {
      "id": "clamp-4096-to-8192",
      "expect": 1460,
      "old": "3f044071",
      "new": "3f084071",
      "before": "a102f837",
      "after": "2c020054"
    }
  ]
}
```

- `old` 支持通配（`??` 或 `?`），`new` 不支持；两者**必须等长**（原地改字节，长度变化会让后续偏移整体位移，v0.3 再谈）；
- `expect` 是上次已知的偏移，用于多处命中时就近消歧；
- `before` / `after` 是上下文，用来把短签名钉死；
- 兼容旧写法：`orig`→`old`、`patched`→`new`、`offset_hint`→`expect`、`context.pre/post`→`before/after`。
- **`old`/`new` 按文件里的原始字节顺序写，不是 objdump 打印的字面值。**
  aarch64 是小端，`objdump` 显示 `cmp w1,#0x1,lsl#12` 的机器码是 `7140043F`，
  写进 spec 必须反成 `3f044071`。把 objdump 字面值直接抄进 spec 是最常见的一类无效补丁：
  `check` 只会报 `lost`，**和「签名真的失效」长得一模一样**，靠人看报告分辨。
  （`lint` 是纯静态检查、不碰目标文件，拦不住这一类——见「状态」一节。）

## 用法

```bash
# 只检查
python3 patchspec/patchspec.py check mylib.spec.json --target mylib-v2.so

# 检查并落地（drifted 按重定位结果写入）
python3 patchspec/patchspec.py apply mylib.spec.json --target mylib-v2.so --out patched.so

# 原地写（自动留 .bak）
python3 patchspec/patchspec.py apply mylib.spec.json --in-place

# 机器可读
python3 patchspec/patchspec.py check mylib.spec.json --target mylib-v2.so --json
```

CI 出口层（JUnit / SARIF / GitHub 注解）：

```bash
PYTHONPATH=patcheck/src python3 -m patcheck check mylib.spec.json --target mylib-v2.so \
  --junit out/junit.xml --sarif out/report.sarif
```

## 仓库结构

| 路径 | 作用 |
|---|---|
| `patchspec/patchspec.py` | **唯一内核**，判定语义只有这一处实现，无第三方依赖 |
| `patcheck/` | CI 出口层，只做格式转换，**不含任何匹配逻辑**（有 CI 红线守着） |
| `bytepin/` | 独立第二实现，用来对拍：两套引擎在同一夹具上必须给出同一判定 |
| `A-line/corpus/` | 真实 aarch64 ELF 语料 + `build.sh`，本 README 里所有数字的来源 |
| `A-line/corpus/win/` | 真实 x86-64 PE32+ 语料（mingw 交叉编译）+ `build.sh`，确定性构建 |
| `tools/run_matrix.py` | 把语料 × 期望判定当回归测试跑，`make matrix` |

## 开发

```bash
make test        # 内核单测 + 对拍 + 真实语料矩阵 + 红线 + 反向用例
python3 tools/run_matrix.py --update   # 确认新结果正确后才用
```

## 状态

内核（v0.2）与真实语料已跑通；出口层 JUnit/SARIF 语义已由测试固定住。

**跨架构已验证到 x86-64 PE**（Windows DLL，mingw-w64 交叉编译，非合成字节）：

| 语料 | 形态 | 判定 |
|---|---|---|
| `w1` | 基线 `-O2` | `ok` @ `0x994` |
| `w1.1` | 同编译器同 `-O2`，只改源码一行 | `ok` @ `0x994`（没有误报漂移） |
| `w11` | 在目标函数前插入新函数，代码真实后移 | `drifted` @ `0x9f4`，**delta +96**，可回写 |
| `w2` | 换 `-O0` | `lost`（签名失效，不是漂移） |

PE 语料可复现，但**需要两个参数，缺一不可**：

```bash
x86_64-w64-mingw32-gcc -O2 -shared \
  -Wl,--no-insert-timestamp,--image-base,0x180000000 \
  -o w1-gcc-O2.dll minicheck.c
```

只加 `--no-insert-timestamp`（去掉链接时间戳）**不够**：实测两次编译仍差 998 字节。
乱源是链接器给每份产物**随机挑的首选镜像基址**，随机基址一动，重定位与绝对地址跟着变。
把 `--image-base` 也固定住、且输出文件名相同，连编两次字节完全一致（实测 0 字节差异，
`w1` = `e6b853e2…`，重建一次哈希不变）。

这条是踩出来的：一开始只加了时间戳参数就对外写「可复现」，实测打脸，现在是两个参数都钉住。

**仍未验证**：几 MB 以上二进制的性能。

（2 字节短签名的误匹配率已量化，不再列为未验证：同文件随机抽样 3,000 个 2 字节串，
恰好命中一处的比例 0.7%，`ok` 对 2 字节签名无信息量 —— 已写进「真实边界」一节。）

## License

MIT
