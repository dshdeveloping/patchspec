/* Windows PE 语料：与 minicheck.c 同构的三类站点
   1) 长度上限比较  2) 校验失败分支  3) 循环边界 */
#include <string.h>
#include <stdint.h>

__declspec(dllexport) int mc_parse_len(const unsigned char *b, int n) {
    if (n < 0) return -1;
    if (n > 4096) return -2;
    int i = 0;
    for (; i < n; i++) if (b[i] == 0xff) return -3;
    return i;
}

__declspec(dllexport) int mc_extra(const unsigned char *b, int n) {
    if (n > 65535) return -1;
    return b[0] & 1;
}

__declspec(dllexport) int mc_verify(const unsigned char *b, int n) {
    if (n < 8) return 0;
    if (memcmp(b, b + 4, 4) != 0) return 0;
    for (int i = 0; i < 4; i++)
        if (b[i] == 0) return 0;
    return 1;
}

__declspec(dllexport) int mc_sum(const unsigned char *b, int n) {
    int s = 0, i = 0;
    while (i < n && i < 64) s += b[i++];
    return s;
}
