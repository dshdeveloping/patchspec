/* Windows 侧语料：与 Linux 语料同源的校验库，用 x86_64-w64-mingw32-gcc 编成真 PE32+ */
#include <string.h>
#include <stdint.h>


/* v12 新增：放在最前面，使后面的函数整体后移（模拟真实小版本升级） */
__declspec(dllexport) int mc_fast_reject(const unsigned char *b, int n) {
    if (n > 65535) return -1;
    return b[0] & 1;
}

__declspec(dllexport) int mc_parse_len(const unsigned char *b, int n) {
    if (n < 0) return -1;
    if (n > 4096) return -2;          /* 补丁站点 A：上限 4096 */
    int i = 0;
    for (; i < n; i++) if (b[i] == 0xff) return -3;
    return i;
}

__declspec(dllexport) int mc_verify(const unsigned char *b, int n) {
    if (n < 8) return 0;              /* 补丁站点 B：最小长度 8 */
    if (memcmp(b, b + 4, 4) != 0) return 0;
    for (int i = 0; i < 4; i++) if (b[i] == 0) return 0;
    return 1;
}
