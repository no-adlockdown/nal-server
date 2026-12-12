"""LDAPS integration fixture with AD-style attributes for the test accounts."""
import os
import socket
import socketserver
import ssl
import struct
import sys

def tlv(tag, data):
    length = len(data)
    width = max(1, (length.bit_length() + 7) // 8)
    prefix = bytes([length]) if length < 128 else bytes([128 + width]) + length.to_bytes(width, "big")
    return bytes([tag]) + prefix + data

def parts(data):
    while data:
        tag, n = data[:2]
        i = 2
        if n >= 128:
            width = n - 128
            n = int.from_bytes(data[i:i+width], "big")
            i += width
        yield tag, data[i:i+n]
        data = data[i+n:]

def sid(rid):
    return bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<5I", 21, 1, 2, 3, rid)

def attr(key, values):
    return tlv(0x30, tlv(4, key.encode()) + tlv(0x31, b"".join(tlv(4, s) for s in values)))

class Directory(socketserver.StreamRequestHandler):
    def handle(self):
        def response(mid, op, payload):
            self.wfile.write(tlv(0x30, tlv(2, mid) + tlv(op, payload)))
        def result(code):
            return tlv(10, bytes([code])) + tlv(4,b"") + tlv(4,b"")
        bound = False
        while self.rfile.read(1) == b"\x30":
            n = self.rfile.read(1)[0]
            if n >= 128:
                n = int.from_bytes(self.rfile.read(n-128), "big")
            (_, mid), (op, body), *_ = parts(self.rfile.read(n))
            args = list(parts(body))
            if op == 0x60:
                dn, password = args[1][1], args[2][1]
                bound = ((dn == b"CN=sync" and password == b"service") or
                         (dn in (b"CN=alice",b"CN=disabled",b"CN=locked") and password == b"user-password"))
                response(mid,0x61,result(0 if bound else 49))
            elif op == 0x63 and bound:
                base = args[0][1]
                if base == b"DC=test":
                    # Decode the equality assertion as LDAP encodes it on the wire.
                    terms = dict(tuple(x[1] for x in parts(data)) for tag,data in parts(args[6][1]) if tag==0xa3)
                    name = terms.get(b"sAMAccountName")
                    if name in (b"alice",b"disabled",b"locked"):
                        response(mid,0x64,tlv(4,b"CN="+name)+tlv(0x30,b""))
                else:
                    fields = [attr("objectSid",[sid(1000)]),attr("tokenGroups",[sid(513),sid(2000)]),
                              attr("userAccountControl",[b"514" if base==b"CN=disabled" else b"512"]),
                              attr("msDS-User-Account-Control-Computed",[b"16" if base==b"CN=locked" else b"0"])]
                    response(mid,0x64,tlv(4,base)+tlv(0x30,b"".join(fields)))
                response(mid,0x65,result(0))
            else:
                return

class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
    daemon_threads=True
    def get_request(self):
        sock,addr=super().get_request()
        return tls.wrap_socket(sock,server_side=True),addr

keys,port_file=sys.argv[1:]
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(os.path.join(keys,"server.pem"),os.path.join(keys,"server.key"))
with Server(("127.0.0.1",0),Directory) as server:
    with open(port_file,"w") as f:
        f.write(str(server.server_address[1]))
    server.serve_forever()
