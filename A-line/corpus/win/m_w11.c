/* 一个真实的小校验库：道道里最典型的三类站点
   1) 长度上限比较（clamp）  2) 校验失败分支  3) 循环边界 */
#include <stdlib.h>

/* 插在 mc_parse_len 之前的假升级代码：模拟真实版本里函数顺序被打乱 */
int mc_preflight(const unsigned char *b, int n) {
    if (n < 0 || b == NULL) return -1;
    if (n > 65535) return -2;
    if (b[0] == 0xff && b[1] == 0xff) return -3;
    for (int i = 0; i < 2; i++) if (b[i] == 0xf0) return -4;
    return 0;
}

#include <string.h>
#include <stdint.h>

int mc_parse_len(const unsigned char *b, int n) {
    if (n < 0) return -1;
    if (n > 4096) return -2;          /* 上限：典型被补丁的目标 */
    int i = 0;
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

int mc_sum(const unsigned char *b, int n) {
    int s = 0, i = 0;
    while (i < n && i < 64) s += b[i++];
    return s;
}
