# Walk .pdata/.xdata UNWIND_INFO + SCOPE_TABLE for a target function
# and extract the C-specific SEH filter RVAs.
#
# @category CERG
# @runtime PyGhidra

from ghidra.program.model.address import Address

import struct


def read_u32(prog, addr_long):
    addr = prog.getAddressFactory().getDefaultAddressSpace().getAddress(addr_long)
    mem = prog.getMemory()
    bs = bytearray()
    for i in range(4):
        bs.append(mem.getByte(addr.add(i)) & 0xff)
    return struct.unpack_from('<I', bytes(bs))[0]


def read_u8(prog, addr_long):
    addr = prog.getAddressFactory().getDefaultAddressSpace().getAddress(addr_long)
    return prog.getMemory().getByte(addr) & 0xff


def find_pdata_entry(prog, target_rva):
    # Scan .pdata section linearly for the RUNTIME_FUNCTION entry covering target_rva
    blocks = prog.getMemory().getBlocks()
    for blk in blocks:
        if blk.getName() != '.pdata':
            continue
        start = blk.getStart().getOffset()
        end = blk.getEnd().getOffset()
        print('[*] .pdata at %x - %x (size %d)' % (start, end, end - start + 1))
        addr_long = start
        while addr_long < end:
            begin = read_u32(prog, addr_long)
            end_rva = read_u32(prog, addr_long + 4)
            uw_rva = read_u32(prog, addr_long + 8)
            if begin == 0:
                break
            if begin <= target_rva < end_rva:
                print('[+] RUNTIME_FUNCTION: begin=%x end=%x unwind=%x' % (begin, end_rva, uw_rva))
                return uw_rva
            addr_long += 12
    return None


def decode_unwind_info(prog, uw_rva, image_base):
    uw_addr = image_base + uw_rva
    first = read_u8(prog, uw_addr)
    version = first & 7
    flags = (first >> 3) & 0x1f
    prolog_size = read_u8(prog, uw_addr + 1)
    n_codes = read_u8(prog, uw_addr + 2)
    frame_info = read_u8(prog, uw_addr + 3)
    print('[*] UNWIND_INFO @%x: ver=%d flags=0x%x prolog=%d n_codes=%d' % (
        uw_addr, version, flags, prolog_size, n_codes))
    # 4-byte aligned unwind codes
    codes_end = uw_addr + 4 + n_codes * 2
    if n_codes % 2 == 1:
        codes_end += 2  # padding
    # Flags: UNW_FLAG_EHANDLER=1, UNW_FLAG_UHANDLER=2, UNW_FLAG_CHAININFO=4
    if flags & 1 or flags & 2:
        handler_rva = read_u32(prog, codes_end)
        print('[+] Exception handler RVA: 0x%x' % handler_rva)
        # SCOPE_TABLE follows the handler RVA (C language-specific data)
        scope_addr = codes_end + 4
        n_entries = read_u32(prog, scope_addr)
        print('[+] SCOPE_TABLE entries: %d @%x' % (n_entries, scope_addr))
        for i in range(min(n_entries, 16)):
            base = scope_addr + 4 + i * 16
            beg = read_u32(prog, base)
            end = read_u32(prog, base + 4)
            handler = read_u32(prog, base + 8)
            target = read_u32(prog, base + 12)
            print('    [%d] try:%x..%x  filter/handler:%x  jumptarget:%x' % (
                i, beg, end, handler, target))
        return handler_rva, n_entries
    return None, 0


def main():
    prog = currentProgram
    image_base = prog.getImageBase().getOffset()
    print('[*] Program: %s base=%x' % (prog.getName(), image_base))

    # Target FUN_14001692c — image base + RVA 0x1692c
    target_rva = 0x1692c
    target_va = image_base + target_rva
    print('[*] Target function VA=%x  RVA=%x' % (target_va, target_rva))

    uw_rva = find_pdata_entry(prog, target_rva)
    if uw_rva is None:
        print('[-] no .pdata entry found')
        return
    decode_unwind_info(prog, uw_rva, image_base)


main()
