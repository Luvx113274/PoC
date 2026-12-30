#!/usr/bin/env python3
"""Minimal Apache Thrift binary-protocol client for Doris FE port 9020 (no auth).

Used for round-2 verification:
  * forward(TMasterOpRequest)  -- unauthenticated FE forward RPC
  * showProcessList(TShowProcessListRequest) -- unauthenticated process list

No third-party thrift package is required.
"""
import argparse
import socket
import struct
import sys

# Thrift compact-ish field type ids (binary protocol)
T_BOOL = 2
T_BYTE = 3
T_DOUBLE = 4
T_I16 = 6
T_I32 = 8
T_I64 = 10
T_STRING = 11
T_STRUCT = 12
T_MAP = 13
T_SET = 14
T_LIST = 15

CALL = 1
REPLY = 2
EXCEPTION = 3
VERSION_1 = 0x80010000


def enc_string(s):
    if isinstance(s, str):
        s = s.encode("utf-8")
    return struct.pack(">i", len(s)) + s


def enc_i32(v):
    return struct.pack(">i", v)


def enc_i64(v):
    return struct.pack(">q", v)


def enc_bool(v):
    return b"\x01" if v else b"\x00"


def field(fid, ftype, payload):
    return struct.pack(">bh", ftype, fid) + payload


def enc_struct(fields):
    return b"".join(fields) + b"\x00"


def t_user_identity(username, host, is_domain=False):
    return enc_struct([
        field(1, T_STRING, enc_string(username)),
        field(2, T_STRING, enc_string(host)),
        field(3, T_BOOL, enc_bool(is_domain)),
    ])


def build_tmaster_op_request(user, db, sql, client_host, client_port,
                             user_host="%", use_ident=True, user_ip=None):
    fields = [
        field(1, T_STRING, enc_string(user)),
        field(2, T_STRING, enc_string(db)),
        field(3, T_STRING, enc_string(sql)),
    ]
    if user_ip is not None:
        fields.append(field(8, T_STRING, enc_string(user_ip)))
    if use_ident:
        fields.append(field(14, T_STRUCT, t_user_identity(user, user_host)))
    if client_host is not None:
        fields.append(field(22, T_STRING, enc_string(client_host)))
    if client_port is not None:
        fields.append(field(23, T_I32, enc_i32(client_port)))
    return enc_struct(fields)


def build_show_processlist_request(show_full=True, ident=None, time_zone="UTC"):
    fields = [field(1, T_BOOL, enc_bool(show_full))]
    if ident is not None:
        fields.append(field(2, T_STRUCT, t_user_identity(*ident)))
    if time_zone:
        fields.append(field(3, T_STRING, enc_string(time_zone)))
    return enc_struct(fields)


def send_call(sock, method, seq, arg_struct):
    header = struct.pack(">I", VERSION_1 | CALL) + enc_string(method) + enc_i32(seq)
    sock.sendall(header + arg_struct)


class Reader:
    def __init__(self, sock=None, buf=b""):
        self.sock = sock
        self.buf = bytearray(buf)

    def take(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("connection closed while reading")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def u8(self):
        return self.take(1)[0]

    def i8(self):
        return struct.unpack(">b", self.take(1))[0]

    def i16(self):
        return struct.unpack(">h", self.take(2))[0]

    def i32(self):
        return struct.unpack(">i", self.take(4))[0]

    def i64(self):
        return struct.unpack(">q", self.take(8))[0]

    def string(self):
        n = self.i32()
        if n < 0 or n > 64 * 1024 * 1024:
            raise ValueError("bad string length %d" % n)
        return self.take(n)

    def value(self, t):
        if t == T_BOOL:
            return bool(self.u8())
        if t == T_BYTE:
            return self.i8()
        if t == T_DOUBLE:
            return struct.unpack(">d", self.take(8))[0]
        if t == T_I16:
            return self.i16()
        if t == T_I32:
            return self.i32()
        if t == T_I64:
            return self.i64()
        if t == T_STRING:
            return self.string()
        if t == T_STRUCT:
            return self.fields()
        if t == T_MAP:
            kt = self.u8()
            vt = self.u8()
            n = self.i32()
            out = []
            for _ in range(n):
                k = self.value(kt)
                v = self.value(vt)
                out.append((k, v))
            return out
        if t in (T_SET, T_LIST):
            et = self.u8()
            n = self.i32()
            return [self.value(et) for _ in range(n)]
        raise ValueError("unsupported thrift type %d" % t)

    def fields(self):
        out = {}
        while True:
            t = self.u8()
            if t == 0:
                return out
            fid = self.i16()
            out[fid] = (t, self.value(t))


def read_message(sock):
    r = Reader(sock)
    first = r.i32()
    if first < 0:
        mtype = first & 0xFF
        name = r.string().decode("utf-8", "replace")
        seq = r.i32()
    else:
        name = r.take(first).decode("utf-8", "replace")
        mtype = r.u8()
        seq = r.i32()
    payload = r.fields()
    return mtype, name, seq, payload


def sanitize_bytes(b, limit=6000):
    try:
        s = b.decode("utf-8")
        if all(ch.isprintable() or ch in "\r\n\t" for ch in s):
            return s[:limit]
    except Exception:
        pass
    out = []
    for byte in b[:limit]:
        if 32 <= byte < 127 or byte in (10, 13, 9):
            out.append(chr(byte))
        else:
            out.append(".")
    return "".join(out)


def render_value(t, v, indent=0, max_str=6000):
    pad = " " * indent
    if t == T_STRING:
        if isinstance(v, bytes):
            text = sanitize_bytes(v, max_str)
            return repr(text) + (" ... (len=%d)" % len(v) if len(v) > max_str else " (len=%d)" % len(v))
        return repr(v)
    if t == T_STRUCT:
        lines = ["{"]
        for fid, (ft, fv) in sorted(v.items()):
            lines.append("%s  field %s: %s" % (pad, fid, render_value(ft, fv, indent + 4, max_str)))
        lines.append(pad + "}")
        return "\n".join(lines)
    if t in (T_LIST, T_SET):
        if not v:
            return "[]"
        lines = ["["]
        for i, item in enumerate(v):
            # element type unknown here; render heuristically
            if isinstance(item, dict):
                lines.append("%s  [%d]: %s" % (pad, i, render_value(T_STRUCT, item, indent + 4, max_str)))
            elif isinstance(item, bytes):
                lines.append("%s  [%d]: %s" % (pad, i, render_value(T_STRING, item, indent + 4, max_str)))
            else:
                lines.append("%s  [%d]: %r" % (pad, i, item))
            if i > 200:
                lines.append("%s  ... (%d items total)" % (pad, len(v)))
                break
        lines.append(pad + "]")
        return "\n".join(lines)
    if t == T_MAP:
        return repr(v)
    return repr(v)


def render_result(payload):
    out = []
    for fid, (ft, fv) in sorted(payload.items()):
        out.append("result field %s (type %d): %s" % (fid, ft, render_value(ft, fv, 2)))
    if not payload:
        out.append("(empty result struct)")
    return "\n".join(out)


def parse_tmaster_result(struct_dict):
    """Return (statusCode, status, errMessage, packet_bytes) from TMasterOpResult fields."""
    def get(fid):
        return struct_dict.get(fid, (None, None))[1]

    return get(6), get(5), get(7), get(2)


def run_forward(args):
    req = build_tmaster_op_request(
        user=args.user,
        db=args.db,
        sql=args.sql,
        client_host=args.client_host if args.client_host else None,
        client_port=args.client_port if args.client_port else None,
        user_host=args.user_host,
        use_ident=not args.no_ident,
        user_ip=args.user_ip,
    )
    args_struct = enc_struct([field(1, T_STRUCT, req)])
    with socket.create_connection((args.host, args.port), timeout=args.timeout) as s:
        s.settimeout(args.timeout)
        send_call(s, "forward", 1, args_struct)
        mtype, name, seq, payload = read_message(s)
    print("== thrift response method=%s type=%s seq=%s ==" % (name, mtype, seq))
    if mtype == EXCEPTION:
        msg = payload.get(1, (None, b""))[1]
        etype = payload.get(2, (None, None))[1]
        if isinstance(msg, bytes):
            msg = msg.decode("utf-8", "replace")
        print("TApplicationException message=%r type=%r" % (msg, etype))
        return 1
    print(render_result(payload))
    if 0 in payload and payload[0][0] == T_STRUCT:
        sc, status, err, packet = parse_tmaster_result(payload[0][1])
        print("---- summary ----")
        print("statusCode=%r status=%r errMessage=%r" % (sc, status, err))
        if packet is not None:
            print("packet_text=%r" % sanitize_bytes(packet if isinstance(packet, bytes) else str(packet).encode()))
    return 0


def run_show_processlist(args):
    ident = None
    if args.ident_user:
        ident = (args.ident_user, args.ident_host, False)
    req = build_show_processlist_request(show_full=args.full, ident=ident, time_zone=args.time_zone)
    args_struct = enc_struct([field(1, T_STRUCT, req)])
    with socket.create_connection((args.host, args.port), timeout=args.timeout) as s:
        s.settimeout(args.timeout)
        send_call(s, "showProcessList", 1, args_struct)
        mtype, name, seq, payload = read_message(s)
    print("== thrift response method=%s type=%s seq=%s ==" % (name, mtype, seq))
    if mtype == EXCEPTION:
        msg = payload.get(1, (None, b""))[1]
        if isinstance(msg, bytes):
            msg = msg.decode("utf-8", "replace")
        print("TApplicationException message=%r" % msg)
        return 1
    if 0 in payload and payload[0][0] == T_STRUCT:
        res = payload[0][1]
        rows = res.get(1, (None, []))[1] or []
        print("processList rows=%d" % len(rows))
        for i, row in enumerate(rows):
            cells = []
            for cell in row:
                if isinstance(cell, bytes):
                    cell = cell.decode("utf-8", "replace")
                cells.append(cell)
            print("row[%d]=%r" % (i, cells))
        return 0
    print(render_result(payload))
    return 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("forward")
    f.add_argument("--host", default="127.0.0.1")
    f.add_argument("--port", type=int, default=9020)
    f.add_argument("--client-host", default="172.30.0.2")
    f.add_argument("--client-port", type=int, default=9010)
    f.add_argument("--user", default="root")
    f.add_argument("--user-host", default="%")
    f.add_argument("--db", default="pdoris")
    f.add_argument("--sql", required=True)
    f.add_argument("--user-ip", default=None)
    f.add_argument("--no-ident", action="store_true", help="omit current_user_ident (legacy user field only)")
    f.add_argument("--timeout", type=float, default=30.0)
    f.set_defaults(func=run_forward)

    p = sub.add_parser("show_processlist")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9020)
    p.add_argument("--ident-user", default=None)
    p.add_argument("--ident-host", default="%")
    p.add_argument("--full", dest="full", action="store_true", default=True)
    p.add_argument("--no-full", dest="full", action="store_false")
    p.add_argument("--time-zone", default="UTC")
    p.add_argument("--timeout", type=float, default=15.0)
    p.set_defaults(func=run_show_processlist)

    args = ap.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
