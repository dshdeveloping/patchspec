#!/bin/bash
set -e
gcc -O2 -fPIC -shared -o v1-gcc-O2.so minicheck.c
gcc -O0 -fPIC -shared -o v2-gcc-O0.so minicheck.c
gcc -O1 -fPIC -shared -o v2b-gcc-O1.so minicheck.c
gcc -O2 -fPIC -shared -o v1.1-gcc-O2.so minicheck_v1_1.c
clang -O2 -fPIC -shared -o v3-clang-O2.so minicheck.c
gcc -O2 -fPIC -shared -o v11-gcc-O2.so minicheck_v11.c   # 新增一段逻辑（主打场景）
ls -la *.so
