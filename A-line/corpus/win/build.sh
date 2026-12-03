#!/bin/bash
# Windows PE32+ 语料：用 mingw-w64 交叉编译出真 PE，不是合成字节。
# 依赖：apt-get install -y gcc-mingw-w64-x86-64
set -e
# 可复现构建，两个条件缺一不可（实测）：
#   1) -Wl,--no-insert-timestamp   去掉链接时间戳
#   2) -Wl,--image-base,0x180000000 固定首选镜像基址
# 只做 1) 不够：两次编译仍差 998 字节，乱源就是链接器给每份产物随机挑的镜像基址。
# 两个都做、且输出文件名相同，连编两次字节完全一致（已实测 0 字节差异）。
MINGW=x86_64-w64-mingw32-gcc

cp ../minicheck.c       minicheck.c
cp ../minicheck_v11.c   minicheck_v11.c

# 只改 mc_sum 循环上限 64 -> 128：真升级的最小形态，补丁站点不动
sed 's/i < 64) s += b\[i++\]/i < 128) s += b[i++]/' minicheck.c > m_v1_1.c
# 在 mc_parse_len 之前插入一个新函数：让补丁站点整体移位，这是真实的重定位场景
python3 - <<'PY'
from pathlib import Path
src = Path("minicheck.c").read_text()
ins = '''#include <stdlib.h>

/* 插在 mc_parse_len 之前的假升级代码：模拟真实版本里函数顺序被打乱 */
int mc_preflight(const unsigned char *b, int n) {
    if (n < 0 || b == NULL) return -1;
    if (n > 65535) return -2;
    if (b[0] == 0xff && b[1] == 0xff) return -3;
    for (int i = 0; i < 2; i++) if (b[i] == 0xf0) return -4;
    return 0;
}

'''
Path("m_w11.c").write_text(src.replace("#include <string.h>", ins + "#include <string.h>", 1))
PY

$MINGW -O2 -shared -Wl,--no-insert-timestamp,--image-base,0x180000000 -o w1-gcc-O2.dll    minicheck.c
$MINGW -O2 -shared -Wl,--no-insert-timestamp,--image-base,0x180000000 -o w1.1-gcc-O2.dll  m_v1_1.c
$MINGW -O2 -shared -Wl,--no-insert-timestamp,--image-base,0x180000000 -o w11-gcc-O2.dll   m_w11.c
$MINGW -O0 -shared -Wl,--no-insert-timestamp,--image-base,0x180000000 -o w2-gcc-O0.dll    minicheck.c
