"""Streaming pcapng reader and Ethernet/IPv4/IPv6 header decoder (struct only, no third-party parser).

Supports: several sections (SHB), both byte orders, IDB if_tsresol (decimal and binary) and if_tsoffset,
EPB with options (opt_comment = code 1, several comments are joined with "\n").
Simple Packet Blocks and obsolete Packet Blocks are rejected (CarDS has neither).
"""
import socket
import struct

SHB, IDB, EPB, SPB, OPB = 0x0A0D0D0A, 1, 6, 3, 2
BOM = 0x1A2B3C4D
VLAN_TPIDS = (0x8100, 0x88A8)
ETH_IPV4, ETH_IPV6, ETH_ARP, ETH_PTP, ETH_AVTP, ETH_LLDP = 0x0800, 0x86DD, 0x0806, 0x88F7, 0x22F0, 0x88CC


def _options(body, off, end):
    """Yield (code, value) from an options area body[off:end]."""
    while off + 4 <= len(body):
        c, l = struct.unpack_from(end + "HH", body, off)
        off += 4
        if c == 0:
            return
        yield c, body[off:off + l]
        off += (l + 3) & ~3


def _read_exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise ValueError(f"truncated pcapng: wanted {n} bytes, got {len(b)}")
    return b


def iter_packets(f, stats=None):
    """Yield (ts_ns, iface_id, wirelen, frame_bytes, comment_str) for every EPB, in file order.

    f     : binary file object (a zip member stream works)
    stats : optional dict, filled with block type counts and the IDB list
    """
    end, idbs, btypes = None, [], {}
    while True:
        head = f.read(8)
        if not head:
            break
        if len(head) < 8:
            raise ValueError("truncated block header")
        bt_le = struct.unpack_from("<I", head, 0)[0]
        if bt_le == SHB:
            bom_raw = _read_exact(f, 4)
            end = "<" if struct.unpack("<I", bom_raw)[0] == BOM else ">"
            if struct.unpack(end + "I", bom_raw)[0] != BOM:
                raise ValueError("bad byte-order magic")
            bl = struct.unpack_from(end + "I", head, 4)[0]
            _read_exact(f, bl - 12)
            idbs = []                       # interface ids are per section
            btypes["SHB"] = btypes.get("SHB", 0) + 1
            continue
        if end is None:
            raise ValueError("block before first SHB")
        bt, bl = struct.unpack_from(end + "II", head, 0)
        body = _read_exact(f, bl - 8)
        if struct.unpack_from(end + "I", body, bl - 12)[0] != bl:
            raise ValueError("block trailing length mismatch")
        body = body[:bl - 12]
        btypes[bt] = btypes.get(bt, 0) + 1
        if bt == IDB:
            linktype, _, snaplen = struct.unpack_from(end + "HHI", body, 0)
            res_div, offset_s = 10**6, 0      # default resolution: microseconds
            for c, v in _options(body, 8, end):
                if c == 9:
                    r = v[0]
                    res_div = 2 ** (r & 0x7F) if r & 0x80 else 10 ** r
                elif c == 14:
                    offset_s = struct.unpack(end + "q", v)[0]
            idbs.append((linktype, res_div, offset_s))
        elif bt == EPB:
            iid, th, tl, cl, ol = struct.unpack_from(end + "IIIII", body, 0)
            frame = body[20:20 + cl]
            com = [v.decode("utf-8", errors="replace") for c, v in _options(body, 20 + ((cl + 3) & ~3), end) if c == 1]
            linktype, res_div, offset_s = idbs[iid]
            raw = (th << 32) | tl
            ts_ns = offset_s * 10**9 + (raw * 10**9) // res_div
            yield ts_ns, iid, ol, frame, "\n".join(com)
        elif bt in (SPB, OPB):
            raise NotImplementedError(f"block type {bt} (simple/obsolete packet block) not supported")
    if stats is not None:
        stats["block_types"] = {str(k): v for k, v in sorted(btypes.items(), key=lambda kv: str(kv[0]))}
        stats["idbs"] = [list(x) for x in idbs]


def parse_comment(c):
    d = {}
    for line in c.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            d[k.strip()] = v.strip()
    return d


def proto_group(inner, ip_proto):
    if inner == ETH_IPV4:
        return {17: "IPv4/UDP", 6: "IPv4/TCP", 1: "IPv4/ICMP"}.get(ip_proto, "IPv4/other")
    if inner == ETH_IPV6:
        return {17: "IPv6/UDP", 6: "IPv6/TCP", 58: "IPv6/ICMPv6"}.get(ip_proto, "IPv6/other")
    return {ETH_ARP: "ARP", ETH_PTP: "gPTP", ETH_AVTP: "AVTP", ETH_LLDP: "LLDP"}.get(inner, "other")


def decode(frame):
    """Header fields of one Ethernet frame. Missing fields are -1 / ""."""
    r = dict(dst_mac=-1, src_mac=-1, n_vlan=0, vlan_id=-1, vlan_pcp=-1, inner_type=-1, ip_ver=-1, ip_proto=-1,
             ip_ttl=-1, ip_src="", ip_dst="", sport=-1, dport=-1, l4_payload_len=-1)
    if len(frame) < 14:
        return r
    r["dst_mac"] = int.from_bytes(frame[0:6], "big")
    r["src_mac"] = int.from_bytes(frame[6:12], "big")
    et = struct.unpack_from(">H", frame, 12)[0]
    p = 14
    while et in VLAN_TPIDS and len(frame) >= p + 4:
        tci, et = struct.unpack_from(">HH", frame, p)
        if r["n_vlan"] == 0:
            r["vlan_id"], r["vlan_pcp"] = tci & 0x0FFF, tci >> 13
        r["n_vlan"] += 1
        p += 4
    r["inner_type"] = et
    q = ip_end = None
    if et == ETH_IPV4 and len(frame) >= p + 20:
        ihl = (frame[p] & 0x0F) * 4
        ff = struct.unpack_from(">H", frame, p + 6)[0]
        r.update(ip_ver=4, ip_proto=frame[p + 9], ip_ttl=frame[p + 8],
                 ip_src=socket.inet_ntop(socket.AF_INET, frame[p + 12:p + 16]),
                 ip_dst=socket.inet_ntop(socket.AF_INET, frame[p + 16:p + 20]))
        ip_end = p + struct.unpack_from(">H", frame, p + 2)[0]
        if ff & 0x1FFF == 0:
            q = p + ihl
    elif et == ETH_IPV6 and len(frame) >= p + 40:
        r.update(ip_ver=6, ip_proto=frame[p + 6], ip_ttl=frame[p + 7],
                 ip_src=socket.inet_ntop(socket.AF_INET6, frame[p + 8:p + 24]),
                 ip_dst=socket.inet_ntop(socket.AF_INET6, frame[p + 24:p + 40]))
        ip_end = p + 40 + struct.unpack_from(">H", frame, p + 4)[0]
        q = p + 40                          # extension headers are not followed (proto = next header value)
    if q is not None and r["ip_proto"] in (6, 17) and len(frame) >= q + 4:
        r["sport"], r["dport"] = struct.unpack_from(">HH", frame, q)
        # from the IP length field, so Ethernet padding is not counted
        if r["ip_proto"] == 17:
            r["l4_payload_len"] = max(ip_end - q - 8, 0)
        elif len(frame) >= q + 13:
            r["l4_payload_len"] = max(ip_end - q - (frame[q + 12] >> 4) * 4, 0)
    return r
