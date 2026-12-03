/* 一个真实的小校验库：道道里最典型的三类站点
   1) 长度上限比较（clamp）  2) 校验失败分支  3) 循环边界 */
#include <string.h>
#include <stdint.h>

int mc_parse_len(const unsigned char *b, int n) {
    if (n < 0) return -1;
    if (n > 4096) return -2;          /* 上限：典型被补丁的目标 */
    int i = 0;
    if (n > 8192) n = 8192;  /* v1.1 新增：硬上限 */
    for (; i < n; i++) if (b[i] == 0xff) return -3;
    return i;
}

int mc_verify(const unsigned char *b, int n) {
    if (n < 8) return 0;
    if (memcmp(b, b + 4, 4) != 0) return 0;   /* 校验失败分支 */
    for (int i = 0; i < 4; i++)
        if (b[i] == 0) return 0;
    return 1;
}

int mc_fast_reject(const unsigned char *b, int n) {
    if (n > 65535) return -1;      /* 新增校验 */
    return b[0] & 1;
}

int mc_sum(const unsigned char *b, int n) {
    int s = 0, i = 0;
    while (i < n && i < 64) s += b[i++];
    return s;
}
