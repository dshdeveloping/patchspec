"""pe.py — 最小 PE/PE32+ 解析：只做补丁工具需要的那点事。

为什么需要它：Windows 上人看到的地址几乎都是 VA 或 RVA
（IDA / x64dbg / Cheat Engine 显示的都是 VA），而补丁落地必须用文件偏移。
两者之间差一张节表。没有这一层，Windows 用户得自己做减法，
而 .text 之外（.rdata / .data）的地址减基址根本不成立。

只依赖标准库，不引入 pefile —— 这个项目当前零第三方依赖，保持它。
"""

MZ = b"MZ"
PE_SIG = b"PE\x00\x00"


class PeError(Exception):
    pass


class Section:
    __slots__ = ("name", "vaddr", "vsize", "raw_off", "raw_size", "flags")

    def __init__(self, name, vaddr, vsize, raw_off, raw_size, flags):
        self.name = name
        self.vaddr = vaddr
        self.vsize = vsize
        self.raw_off = raw_off
        self.raw_size = raw_size
        self.flags = flags

    def __repr__(self):
        return "<Section %s rva=0x%x size=0x%x off=0x%x>" % (
            self.name, self.vaddr, self.vsize, self.raw_off)


class PE:
    def __init__(self, data: bytes):
        if len(data) < 0x40 or data[:2] != MZ:
            raise PeError("不是 PE：缺少 MZ 头")
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if e_lfanew + 0x18 > len(data) or data[e_lfanew:e_lfanew + 4] != PE_SIG:
            raise PeError("不是 PE：0x%x 处没有 PE\\0\\0 签名" % e_lfanew)
        coff = e_lfanew + 4
        self.machine = int.from_bytes(data[coff:coff + 2], "little")
        self.n_sections = int.from_bytes(data[coff + 2:coff + 4], "little")
        self.opt_size = int.from_bytes(data[coff + 16:coff + 18], "little")
        opt = coff + 20
        self.opt_off = opt
        magic = int.from_bytes(data[opt:opt + 2], "little")
        if magic == 0x20B:
            self.kind = "PE32+"
            self.image_base = int.from_bytes(data[opt + 24:opt + 32], "little")
            self.size_of_headers = int.from_bytes(data[opt + 60:opt + 64], "little")
            self.section_align = int.from_bytes(data[opt + 32:opt + 36], "little")
            self.file_align = int.from_bytes(data[opt + 36:opt + 40], "little")
        elif magic == 0x10B:
            self.kind = "PE32"
            self.image_base = int.from_bytes(data[opt + 28:opt + 32], "little")
            self.size_of_headers = int.from_bytes(data[opt + 60:opt + 64], "little")
            self.section_align = int.from_bytes(data[opt + 32:opt + 36], "little")
            self.file_align = int.from_bytes(data[opt + 36:opt + 40], "little")
        else:
            raise PeError("未知的 Optional Header magic: 0x%x" % magic)

        sec_off = opt + self.opt_size
        self.sections = []
        for i in range(self.n_sections):
            s = sec_off + i * 40
            if s + 40 > len(data):
                raise PeError("节表越界（声明的节数 %d 不可信）" % self.n_sections)
            name = data[s:s + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize = int.from_bytes(data[s + 8:s + 12], "little")
            vaddr = int.from_bytes(data[s + 12:s + 16], "little")
            raw_size = int.from_bytes(data[s + 16:s + 20], "little")
            raw_off = int.from_bytes(data[s + 20:s + 24], "little")
            flags = int.from_bytes(data[s + 36:s + 40], "little")
            self.sections.append(Section(name, vaddr, vsize, raw_off, raw_size, flags))
        self.size = len(data)

    # --- 地址换算 ---------------------------------------------------
    def rva_to_off(self, rva: int) -> int:
        """RVA -> 文件偏移。落在节头里（SizeOfHeaders 以内）的直接返回 rva。"""
        if rva < self.size_of_headers:
            return rva
        for s in self.sections:
            span = max(s.vsize, s.raw_size)
            if s.vaddr <= rva < s.vaddr + span:
                delta = rva - s.vaddr
                if delta >= s.raw_size:
                    raise PeError(
                        "RVA 0x%x 落在节 %s 的未初始化区（vsize 0x%x > raw 0x%x）"
                        % (rva, s.name, s.vsize, s.raw_size))
                return s.raw_off + delta
        raise PeError("RVA 0x%x 不在任何节里" % rva)

    def off_to_rva(self, off: int) -> int:
        for s in self.sections:
            if s.raw_off <= off < s.raw_off + s.raw_size:
                return s.vaddr + (off - s.raw_off)
        return off  # 头部区域

    def va_to_off(self, va: int) -> int:
        return self.rva_to_off(va - self.image_base)

    def off_to_va(self, off: int) -> int:
        return self.image_base + self.off_to_rva(off)

    def section_of_off(self, off: int):
        for s in self.sections:
            if s.raw_off <= off < s.raw_off + s.raw_size:
                return s
        return None

    def summary(self) -> str:
        lines = ["%s  image_base=0x%x  sections=%d  size=%d"
                 % (self.kind, self.image_base, len(self.sections), self.size)]
        for s in self.sections:
            lines.append("  %-8s rva=0x%-8x vsize=0x%-7x off=0x%-7x raw=0x%x"
                         % (s.name, s.vaddr, s.vsize, s.raw_off, s.raw_size))
        return "\n".join(lines)


def is_pe(data: bytes) -> bool:
    """只认文件头，不做完整校验：用于自动识别，误判成本低。"""
    if len(data) < 0x40 or data[:2] != MZ:
        return False
    try:
        e = int.from_bytes(data[0x3C:0x40], "little")
    except Exception:
        return False
    return e + 4 <= len(data) and data[e:e + 4] == PE_SIG


def parse(data: bytes):
    """是 PE 就返回 PE 对象，否则返回 None（不抛错，方便调用方按需分支）。"""
    return PE(data) if is_pe(data) else None
