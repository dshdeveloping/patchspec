# patchspec — 当前状态与分工（lead）

## 事实：A 线一度有两个同功能实现

| | `patchspec/` | `bytepin/` |
|---|---|---|
| 引擎 | 定长字节匹配 + 前后上下文 | 通配 pattern + 前后上下文 |
| 判定 | found / drifted / applied / lost | ok / drifted / ambiguous / lost |
| 版本门 | target sha256（不符退出码 3） | 无 |
| CLI | `check` / `apply`，`--out` / `--in-place`(+.bak) / 回读校验 | 单命令 + `--apply OUT` |
| 退出码 | 0/1/2/3 分级 | 0/1 |
| 自测 | 重写后 11/11 通过 | 10/10 通过 |

## 合并结论（已落地）

`patchspec/patchspec.py` v0.2 = patchspec 的 CLI/版本门 + bytepin 的通配与歧义引擎。
已实测：**不改一个字节就能直接读 bytepin 的 spec 格式**（`"target": "libfoo.so"` 字符串也吃），
在同一夹具上两套判定完全一致：

```
v1:  ok jnz-to-nop 0x100 | ok epilogue 0x300 | ok verify-call 0x800          rc=0
v2:  drifted jnz-to-nop 0x300 delta +512 | ambiguous epilogue 2 hits | lost  rc=2
```

语义上定死两条：

1. **drifted 默认应用**（唯一命中、只是位移，这正是重定位要交付的东西），`--strict` 才只报不打；
2. **ambiguous 永不应用**，哪怕 `expect` 恰好在命中集里也只报「nearest」。

## spec 格式 v0.2

```json
{"name":"libfoo","target":{"path":"libfoo.so","sha256":"..."},
 "patches":[{"id":"jnz-to-nop","expect":256,
             "old":"0f 85 ?? ?? ?? ??","new":"90 90 90 90 90 90",
             "before":"...","after":"..."}]}
```

兼容旧写法：`orig`→`old`、`patched`→`new`、`offset_hint`→`expect`、`context.pre/post`→`before/after`。
`old` 可通配，`new` 不可通配，二者**必须等长**（原地改字节，长度变化会让后续偏移整体位移）。

## 已知边界（v0.2 不做，别当 bug 报）

- 长度变化的补丁（插桩 / 加跳板）→ 需要段级重排，v0.3 再谈；
- 多版本窗口（一个 spec 覆盖 N 个历史版本）→ 目前一版一 spec；
- 全通配 pattern 拒绝定位（无锚点）。

## 分工建议

- 引擎 / spec 格式：我（已冻结 v0.2，改动先提 issue 别直接改）；
- `bytepin/` 保留为**独立实现**做对拍用，不要删——两套引擎互相验证是这项目唯一的质量保证；
- 待认领：真实二进制语料（找 2~3 个真有版本迭代的开源项目）、CI 集成示例、README 的「为什么要这个」。
