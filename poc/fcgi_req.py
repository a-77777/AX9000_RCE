#!/usr/bin/env python3
"""Minimal FastCGI client to talk directly to the emulated LuCI backend."""
import socket
import struct
import sys


def enc_len(n):
    if n < 128:
        return bytes([n])
    return struct.pack(">I", n | 0x80000000)


def nv(name, value):
    b = name.encode() + value.encode()
    return enc_len(len(name)) + enc_len(len(value)) + b


def rec(rtype, req_id, data):
    return struct.pack(">BBHHBB", 1, rtype, req_id, len(data), 0, 0) + data


def request(params, stdin=b"", host="127.0.0.1", port=8920, timeout=30):
    s = socket.create_connection((host, port), timeout=timeout)
    rid = 1
    s.sendall(rec(1, rid, struct.pack(">HB5x", 1, 0)))
    p = b"".join(nv(k, v) for k, v in params.items())
    for i in range(0, len(p), 65535):
        s.sendall(rec(4, rid, p[i:i + 65535]))
    s.sendall(rec(4, rid, b""))
    for i in range(0, len(stdin), 65535):
        s.sendall(rec(5, rid, stdin[i:i + 65535]))
    s.sendall(rec(5, rid, b""))
    out, err = b"", b""
    while True:
        hdr = s.recv(8)
        if len(hdr) < 8:
            break
        ver, rtype, rid2, clen, plen, _ = struct.unpack(">BBHHBB", hdr)
        body = b""
        while len(body) < clen:
            chunk = s.recv(clen - len(body))
            if not chunk:
                break
            body += chunk
        if plen:
            s.recv(plen)
        if rtype == 6:
            out += body
        elif rtype == 7:
            err += body
        elif rtype == 3:
            break
    s.close()
    return out, err


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/web/init"
    method = sys.argv[2] if len(sys.argv) > 2 else "GET"
    body = sys.argv[3].encode() if len(sys.argv) > 3 else b""
    port = int(sys.argv[4]) if len(sys.argv) > 4 else 8920
    if "?" in path:
        path_info, qs = path.split("?", 1)
    else:
        path_info, qs = path, ""
    params = {
        "SCRIPT_FILENAME": "/www/cgi-bin/luci",
        "SCRIPT_NAME": "/cgi-bin/luci",
        "PATH_INFO": path_info,
        "REQUEST_METHOD": method,
        "QUERY_STRING": qs,
        "REQUEST_URI": "/cgi-bin/luci" + path,
        "DOCUMENT_ROOT": "/www",
        "GATEWAY_INTERFACE": "CGI/1.1",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_SOFTWARE": "nginx",
        "SERVER_NAME": "miwifi.com",
        "HTTP_HOST": "miwifi.com",
        "REMOTE_ADDR": "192.168.31.100",
        "REMOTE_PORT": "43210",
        "SERVER_ADDR": "192.168.31.1",
        "SERVER_PORT": "80",
        "CONTENT_TYPE": "application/x-www-form-urlencoded",
        "CONTENT_LENGTH": str(len(body)),
    }
    out, err = request(params, body, port=port)
    sys.stdout.buffer.write(out)
    if err:
        sys.stderr.write("\n--- STDERR ---\n" + err.decode("utf-8", "replace"))


if __name__ == "__main__":
    main()
