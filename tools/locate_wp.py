#!/usr/bin/env python3
"""定位 MTK LK 中的分区写保护流程。

用法:
    python3 locate_wp.py lk_b.img

依赖: capstone (反汇编可选，用于打印代码)
    pip install capstone

原理:
    LK 为裸二进制，前面是 MTK header。代码里的字符串引用由
    ADRP + ADD 两条指令组成。ADRP 是页相对寻址，因此:

        target_file_off = ((pc_off - hdr) & ~0xFFF) + (imm << 12) + imm12 + hdr

    只要 hdr 猜对，字符串引用就能被精确还原。脚本会自动尝试常见 hdr 值。
"""
import struct
import sys

# 感兴趣的字符串（按需扩充）
WANTED = {
    0x12975e: "[SEC] Bypass Write Protect!",
    0x12fb0f: "%s:%d: write protect result = %d",
    0x10f2f8: "set_write_protect",
    0x130fdf: "sec_write_protect_flow",
    0x11011c: "[Part_WP]Input name is NULL",
    0x110139: "[Part_WP] bio set fialed",
}

POSSIBLE_HDRS = [0, 0x40, 0x80, 0x100, 0x180, 0x200, 0x400, 0x800, 0x1000]


def sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def parse_adrp(ins):
    immhi = (ins >> 5) & 0x7FFFF
    immlo = (ins >> 29) & 0x3
    imm = (immhi << 2) | immlo
    return sext(imm, 21)


def main(path):
    data = open(path, 'rb').read()
    n = len(data)
    print(f"[+] {path}: {n} bytes")

    pairs = []
    for i in range(0, n - 8, 4):
        if (data[i + 3] & 0x9F) != 0x90:      # ADRP 操作码
            continue
        ins = struct.unpack_from('<I', data, i)[0]
        nxt = struct.unpack_from('<I', data, i + 4)[0]
        rd = ins & 0x1F
        # ADD Xd, Xn, #imm12  (64-bit)
        if (nxt & 0xFF800000) != 0x91000000 or ((nxt >> 5) & 0x1F) != rd:
            continue
        pairs.append((i, parse_adrp(ins), (nxt >> 10) & 0xFFF))

    print(f"[+] ADRP+ADD pairs: {len(pairs)}")

    best_hdr, best_hits = None, []
    for hdr in POSSIBLE_HDRS:
        hits = []
        for (i, imm, add) in pairs:
            d = i - hdr
            if d < 0:
                continue
            t = ((d & ~0xFFF) + (imm << 12) + add + hdr)
            if t in WANTED:
                hits.append((i, t))
        if len(hits) > len(best_hits):
            best_hdr, best_hits = hdr, hits

    if not best_hits:
        print("[-] 未找到引用，检查字符串偏移是否准确")
        return 1

    print(f"[+] 推测 MTK header 大小: 0x{best_hdr:x}")
    print(f"[+] 命中 {len(best_hits)} 处引用:\n")
    for i, t in sorted(best_hits):
        print(f"    code 0x{i:06x}  ->  0x{t:06x}   {WANTED[t]}")

    try:
        import capstone
    except ImportError:
        print("\n[i] 安装 capstone 可自动反汇编: pip install capstone")
        return 0

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    lo = min(i for i, _ in best_hits) - 0x40
    lo = max(0, lo)
    hi = min(n, lo + 0x400)
    print(f"\n[+] 反汇编 0x{lo:06x} - 0x{hi:06x}:\n")
    for ins in md.disasm(data[lo:hi], lo):
        b = ' '.join(f'{x:02x}' for x in ins.bytes)
        print(f"0x{ins.address:06x}: {b:<12} {ins.mnemonic:<8} {ins.op_str}")
    return 0


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    sys.exit(main(sys.argv[1]))
