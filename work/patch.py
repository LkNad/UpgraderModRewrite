#!/usr/bin/env python3
"""Replace the 1024 item-count cap with 1_000_000 in upgrader class files."""
import struct, sys

NEW = 1_000_000
OLD_INT = 1024
OLD_DBL = 1024.0

def patch(path):
    d = bytearray(open(path, 'rb').read())
    if d[0:4] != b'\xca\xfe\xba\xbe':
        return None
    cp_count = struct.unpack('>H', d[8:10])[0]
    i = 10
    tags = {}     # cp index -> tag
    value_off = {}  # cp index -> offset of value bytes (for INT/DOUBLE)
    idx = 1
    changed = []
    while idx < cp_count:
        tag = d[i]
        tags[idx] = tag
        if tag == 1:      # Utf8
            ln = struct.unpack('>H', d[i+1:i+3])[0]; i += 3 + ln
        elif tag in (7, 8, 16, 19, 20):
            i += 3
        elif tag in (9, 10, 11, 12, 17, 18):
            i += 5
        elif tag == 3 or tag == 4:   # Integer, Float
            value_off[idx] = i + 1
            v = struct.unpack('>i' if tag == 3 else '>f', d[i+1:i+5])[0]
            if v == OLD_INT:
                changed.append(('INT', idx, i + 1))
            i += 5
        elif tag == 5 or tag == 6:   # Long, Double
            value_off[idx] = i + 1
            v = struct.unpack('>q' if tag == 5 else '>d', d[i+1:i+9])[0]
            if v == OLD_DBL:
                changed.append(('DOUBLE', idx, i + 1))
            i += 9; tags[idx+1] = None; idx += 1
        elif tag == 15:
            i += 4
        else:
            raise RuntimeError(f'unknown tag {tag} at {i} in {path}')
        idx += 1
    cp_end = i

    # --- parse class header + fields/methods to locate Code attributes ---
    def u2(p): return struct.unpack('>H', d[p:p+2])[0]
    def u4(p): return struct.unpack('>I', d[p:p+4])[0]

    # map cp index -> utf8 bytes (for attribute names)
    utf8 = {}
    q = 10
    kdx = 1
    while kdx < cp_count:
        tg = d[q]
        if tg == 1:
            ln = struct.unpack('>H', d[q+1:q+3])[0]
            utf8[kdx] = bytes(d[q+3:q+3+ln]); q += 3 + ln
        elif tg in (7, 8, 16, 19, 20): q += 3
        elif tg in (9, 10, 11, 12, 17, 18): q += 5
        elif tg in (3, 4): q += 5
        elif tg in (5, 6): q += 9; kdx += 1
        elif tg == 15: q += 4
        else: raise RuntimeError('bad tag')
        kdx += 1

    # after cp: access(2), this(2), super(2), interfaces_count(2), interfaces...
    iface_count = u2(cp_end + 6)
    pc = cp_end + 8 + iface_count * 2
    fcnt = u2(pc); pc += 2
    for _ in range(fcnt):
        pc += 6
        acnt = u2(pc); pc += 2
        for _ in range(acnt):
            alen = u4(pc + 2); pc += 6 + alen
    mcnt = u2(pc); pc += 2
    code_ranges = []
    for _ in range(mcnt):
        pc += 6
        acnt = u2(pc); pc += 2
        for _ in range(acnt):
            aidx = u2(pc); alen = u4(pc + 2); astart = pc + 6
            if utf8.get(aidx) == b'Code':
                clen = u4(astart + 4)
                code_ranges.append((astart + 8, clen))
            pc += 6 + alen

    # --- bytecode scan inside Code arrays only: sipush 1024 ---
    int_cp_index = None
    for kind, cidx, off in changed:
        if kind == 'INT':
            int_cp_index = cidx  # reuse existing Integer 1024 entry (value overwritten below)
            break

    sipush_hits = []
    for (cstart, clen) in code_ranges:
        end = cstart + clen
        k = cstart
        while k < end - 2:
            if d[k] == 0x11 and struct.unpack('>h', d[k+1:k+3])[0] == OLD_INT:
                sipush_hits.append(k)
                k += 3
            else:
                k += 1

    if sipush_hits and int_cp_index is None:
        # append Integer cp entry right after the last cp entry
        insert_at = cp_end
        d[insert_at:insert_at] = b'\x03' + struct.pack('>i', NEW)
        struct.pack_into('>H', d, 8, cp_count + 1)
        int_cp_index = cp_count
        cp_count += 1
        shift = 3
        changed = [(k2, c2, o2 + shift if o2 >= insert_at else o2) for (k2, c2, o2) in changed]
        sipush_hits = [h + shift for h in sipush_hits]
        code_ranges = [(a + shift, bnd) for (a, bnd) in code_ranges]
        print(f'{path}: appended Integer cp entry #{int_cp_index} = {NEW}')

    for pos in sipush_hits:
        assert d[pos] == 0x11, f'byte mismatch at {pos}'
        d[pos] = 0x00                      # nop (keeps branch offsets valid)
        d[pos+1] = 0x14                    # ldc_w
        d[pos+2] = (int_cp_index >> 8) & 0xFF
        d[pos+3] = int_cp_index & 0xFF
        print(f'{path}: bytecode @{pos} sipush 1024 -> ldc_w #{int_cp_index} ({NEW})')

    for kind, cidx, off in changed:
        if kind == 'INT':
            struct.pack_into('>i', d, off, NEW)
        else:
            struct.pack_into('>d', d, off, float(NEW))
        print(f'{path}: cp#{cidx} {kind} 1024 -> {NEW}')

    if changed or sipush_hits:
        open(path, 'wb').write(d)
    return len(changed) + len(sipush_hits)

if __name__ == '__main__':
    total = 0
    for p in sys.argv[1:]:
        n = patch(p)
        if n:
            total += n
    print('total patched constants:', total)
