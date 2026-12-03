#!/bin/bash
set -e
gcc   -O2 -fPIC -shared -o v1-gcc-O2.so       minicheck.c          # 基线
gcc   -O0 -fPIC -shared -o v2-gcc-O0.so       minicheck.c          # 换 -O0（已知边界：签名失效）
gcc   -O1 -fPIC -shared -o v2b-gcc-O1.so      minicheck.c          # 换 -O1
clang -O2 -fPIC -shared -o v3-clang-O2.so     minicheck.c          # 换编译器
gcc   -O2 -fPIC -shared -o v11-gcc-O2.so      minicheck_v11.c      # 源码新增一段逻辑（主打场景）

# v1.1 = 同编译器、同 -O2、只改 mc_sum 的循环上限 64 -> 128，真升级的最小形态。
# 它必须是独立编译产物，不能是 v1 的副本：曾经被 cp 覆盖过一次，矩阵里那条
# 「改源码一行」的用例就退化成恒等用例，什么都证明不了。
gcc   -O2 -fPIC -shared -o v1.1-gcc-O2.so     minicheck_v1_1.c
