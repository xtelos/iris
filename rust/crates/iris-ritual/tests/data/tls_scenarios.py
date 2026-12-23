"""(P8-32; cutover: the certificate maker it imports, `tls_certs.py`, is the copy beside it. Only `serve` remains: the `probe` mode, which ran the frozen `iris.preflight.check`, went with the frozen tree (its answers are recorded in `frozen/tls_differential.json`).)
The TLS preflight's scenario server and the frozen Python's answers (P8-32), for `tests/tls_differential.rs`.

    python3 tls_scenarios.py serve REPO           builds the certificates (the `openssl` tool, required) and the servers, prints ONE json line
                                                  {"scenarios": [...]} and serves until stdin closes

A scenario is {name, url, env: {NAME: value | null}, timeout, sandbox?: {name, port, connect, ca_file}}. `env` is what the process environment holds
for that one probe (null unsets it); `sandbox` makes the URL one a declared sandbox copy of the `app` profile serves, so the check takes its pinned,
dial-an-IP path.

Everything is served on loopback by this one process, each scenario on its own port. Nothing here is a secret: the keys die with the temporary directory.
"""
import base64
import json
import os
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import warnings

warnings.simplefilter("ignore")

DEV_HOST = "remote-demo-dev.example-domains.test"
NOWHERE = "/nonexistent-iris-tls"


def load(root):
    """The directory beside this file holds `tls_certs.py`; `root` (the repository) is kept as the second argument the Rust test passes."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def listener(host="127.0.0.1"):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, 0))
    s.listen(16)
    return s


def serve_forever(ls, handle):
    def loop():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def tls_context(cert, key, **kw):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if kw.get("weak"):
        # the SERVER may serve a key or a digest the client's security level refuses; that refusal is what the scenario is for
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.load_cert_chain(cert, key)
    if kw.get("max12"):
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if kw.get("ciphers"):
        ctx.set_ciphers(kw["ciphers"])
    if kw.get("old"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    if kw.get("client_ca"):
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(kw["client_ca"])
    return ctx


RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


def handler_for(behaviour, ctx):
    def handle(c):
        try:
            if behaviour == "drop":
                c.recv(4096)
                c.close()
            elif behaviour == "reset":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                c.close()
            elif behaviour == "silent":
                time.sleep(6)
                c.close()
            elif behaviour == "plain400":
                c.recv(4096)
                c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                c.close()
            elif behaviour == "garbage":
                c.recv(4096)
                c.sendall(b"\x00\x01\x02garbage")
                c.close()
            elif behaviour == "plain200":
                c.recv(4096)
                c.sendall(RESPONSE)
                c.close()
            else:
                s = ctx.wrap_socket(c, server_side=True)
                if behaviour == "http200":
                    s.recv(4096)
                    s.sendall(RESPONSE)
                elif behaviour == "http503":
                    s.recv(4096)
                    s.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                elif behaviour == "tls_silent":
                    time.sleep(6)
                elif behaviour == "tls_close":
                    # read the request before closing: a close with the request still unread is answered with an RST (ConnectionResetError on the
                    # client), a race the recording (RemoteDisconnected) did not lose. The sibling `drop` reads first too. Bounded, so a client that
                    # never sends cannot hold the thread; a request in two TLS records is read to the end of its head.
                    s.settimeout(5)
                    head = b""
                    while b"\r\n\r\n" not in head:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        head += chunk
                elif behaviour == "tls_garbage":
                    s.recv(4096)
                    s.sendall(b"garbage no newline")
                elif behaviour == "tls_100":
                    s.recv(4096)
                    s.sendall(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                s.close()
        except Exception:
            try:
                c.close()
            except Exception:
                pass
    return handle


def swap_outer_signature_algorithm(src, dst):
    """A copy of the certificate in `src` whose OUTER signatureAlgorithm says ecdsa-with-SHA384 where the signature is ecdsa-with-SHA256 (the copy inside the
    TBS part is left alone). The signature is made with the key of the issuer, so only the declared algorithm is wrong."""
    der = ssl.PEM_cert_to_DER_cert(open(src).read())
    old = bytes.fromhex("300a06082a8648ce3d040302")
    new = bytes.fromhex("300a06082a8648ce3d040303")
    assert der.count(old) == 2, der.count(old)
    at = der.rindex(old)
    with open(dst, "w") as f:
        f.write(ssl.DER_cert_to_PEM_cert(der[:at] + new + der[at + len(old):]))


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_wrap(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def der_read(buf, at=0):
    """(tag, start of content, end of content) of the TLV at `at`."""
    tag = buf[at]
    n = buf[at + 1]
    at += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[at:at + k], "big")
        at += k
    return tag, at, at + n


def trusted_variant(src, dst, *args):
    """`openssl x509 -trustout` of the certificate in `src`: a `TRUSTED CERTIFICATE` block carrying OpenSSL's own trust and reject lists."""
    from tls_certs import run
    run("openssl", "x509", "-in", src, "-trustout", *args, "-out", dst)
    return dst


_SERIAL = [5000]


def sign_csr(d, name, subject, ca_pair, ext_lines, key):
    """A certificate for `key` named by the whole subject `/CN=.../emailAddress=...`, signed by `ca_pair` with `openssl x509 -req` (no policy: the
    subject is kept as it is) and exactly the extension lines given."""
    from tls_certs import run
    csr = os.path.join(d, name + ".csr")
    run("openssl", "req", "-new", "-key", key, "-subj", subject, "-out", csr)
    cnf = os.path.join(d, name + ".ext")
    with open(cnf, "w") as f:
        f.write("[ext]\n" + "\n".join(ext_lines) + "\n")
    _SERIAL[0] += 1
    out = os.path.join(d, name + ".pem")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca_pair[0], "-CAkey", ca_pair[1], "-set_serial", str(_SERIAL[0]), "-days", "3650", "-extfile", cnf,
        "-extensions", "ext", "-sha256", "-out", out)
    return out


def change_inner_signature_algorithm(src, dst, ca_key, d):
    """A copy of the certificate in `src` whose INNER signature algorithm (the one in the signed part) says ecdsa-with-SHA384 where the outer one, and the
    signature, which is made again over the changed signed part with `ca_key`, are ecdsa-with-SHA256. Only the two declarations disagree."""
    from tls_certs import run
    der = ssl.PEM_cert_to_DER_cert(open(src).read())
    _, c0, _ = der_read(der)
    _, t0, t1 = der_read(der, c0)
    tbs = der[c0:t1]
    old = bytes.fromhex("300a06082a8648ce3d040302")
    new = bytes.fromhex("300a06082a8648ce3d040303")
    assert tbs.count(old) == 1, tbs.count(old)
    tbs2 = tbs.replace(old, new)
    tbs_file = os.path.join(d, "inner-tbs.bin")
    sig_file = os.path.join(d, "inner-sig.bin")
    open(tbs_file, "wb").write(tbs2)
    run("openssl", "dgst", "-sha256", "-sign", ca_key, "-out", sig_file, tbs_file)
    sig = open(sig_file, "rb").read()
    body = tbs2 + old + der_wrap(0x03, b"\x00" + sig)
    with open(dst, "w") as f:
        f.write(ssl.DER_cert_to_PEM_cert(der_wrap(0x30, body)))
    return dst


def pem_block(der, label):
    """A PEM block of `label` over `der` (64-column lines)."""
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(lines), label)


def cert_der(src):
    """The DER of the certificate in `src` (a `CERTIFICATE` or a `TRUSTED CERTIFICATE` block: the bytes after the certificate itself are dropped)."""
    text = open(src).read().replace("TRUSTED CERTIFICATE", "CERTIFICATE")
    der = ssl.PEM_cert_to_DER_cert(text)
    _, _, end = der_read(der)
    return der[:end]


def with_aux(src, dst, aux, label="TRUSTED CERTIFICATE"):
    """The certificate of `src` followed by the raw bytes `aux` (what OpenSSL's `X509_CERT_AUX` is), in a block labelled `label`."""
    with open(dst, "w") as f:
        f.write(pem_block(cert_der(src) + aux, label))
    return dst


def relabel(src, dst):
    """The block of `src` (a `TRUSTED CERTIFICATE`, aux bytes and all) under the label `CERTIFICATE`."""
    der = ssl.PEM_cert_to_DER_cert(open(src).read().replace("TRUSTED CERTIFICATE", "CERTIFICATE"))
    with open(dst, "w") as f:
        f.write(pem_block(der, "CERTIFICATE"))
    return dst


def oid_list(*oids_hex):
    return b"".join(der_wrap(0x06, bytes.fromhex(o)) for o in oids_hex)


def change_subject_email_to_utf8(src, dst, ca_key, d):
    """A copy of the certificate in `src` whose subject `emailAddress` is a UTF8String where it was an IA5String (same length), re-signed over the changed
    signed part with `ca_key` (an EC key: the signature algorithm is ecdsa-with-SHA256 inside and out)."""
    from tls_certs import run
    der = ssl.PEM_cert_to_DER_cert(open(src).read())
    _, c0, _ = der_read(der)
    _, t0, t1 = der_read(der, c0)
    tbs = der[c0:t1]
    tag = bytes.fromhex("06092a864886f70d010901") + b"\x16"
    assert tbs.count(tag) == 1, tbs.count(tag)
    tbs2 = tbs.replace(tag, tag[:-1] + b"\x0c")
    tbs_file = os.path.join(d, "utf8mail-tbs.bin")
    sig_file = os.path.join(d, "utf8mail-sig.bin")
    open(tbs_file, "wb").write(tbs2)
    run("openssl", "dgst", "-sha256", "-sign", ca_key, "-out", sig_file, tbs_file)
    sig = open(sig_file, "rb").read()
    algid = bytes.fromhex("300a06082a8648ce3d040302")
    with open(dst, "w") as f:
        f.write(ssl.DER_cert_to_PEM_cert(der_wrap(0x30, tbs2 + algid + der_wrap(0x03, b"\x00" + sig))))
    return dst


def build(root):
    load(root)
    from tls_certs import Maker
    d = tempfile.mkdtemp(prefix="iris-tls-diff-")
    m = Maker(d)
    out = []
    keep = []

    ca = m.issue("ca", "Test CA", ca=True, san=None, ku="keyCertSign,cRLSign")
    inter = m.issue("inter", "Test Intermediate", issuer=ca, ca=True, san=None, ku="keyCertSign,cRLSign")
    other_ca = m.issue("other_ca", "Other CA", ca=True, san=None, ku="keyCertSign")
    ca_same = m.issue("ca_same", "Test CA", ca=True, san=None, ku="keyCertSign")
    old = dict(start="20000101000000Z", end="20010101000000Z")
    future = dict(start="29000101000000Z", end="29010101000000Z")
    host_san = "DNS:localhost,IP:127.0.0.1,IP:::1,DNS:" + DEV_HOST

    leaf = m.issue("leaf", "leaf", issuer=ca, san=host_san)
    leaf_rsa = m.issue("leaf_rsa", "leaf-rsa", issuer=ca, san=host_san, kind="rsa")
    leaf_i = m.issue("leaf_i", "leaf-i", issuer=inter, san=host_san)
    ss_true = m.issue("ss_true", "ss-true", ca=True, san=host_san)
    ss_false = m.issue("ss_false", "ss-false", san=host_san)
    ss_ku = m.issue("ss_ku", "ss-ku", san=host_san, ku="digitalSignature,keyEncipherment")
    ss_certsign = m.issue("ss_certsign", "ss-certsign", ca=True, san=host_san, ku="digitalSignature,keyCertSign")
    ss_same1 = m.issue("ss_same1", "same-name", san=host_san)
    ss_same2 = m.issue("ss_same2", "same-name", san=host_san)
    ss_expired = m.issue("ss_expired", "ss-expired", san=host_san, **old)
    ss_future = m.issue("ss_future", "ss-future", san=host_san, **future)
    expired = m.issue("expired", "expired", issuer=ca, san=host_san, **old)
    future_leaf = m.issue("future_leaf", "future", issuer=ca, san=host_san, **future)
    wrongname = m.issue("wrongname", "wrong", issuer=ca, san="DNS:other.test,IP:10.9.8.7")
    exp_wrong = m.issue("exp_wrong", "expwrong", issuer=ca, san="DNS:other.test", **old)
    exp_inter = m.issue("exp_inter", "exp-inter", issuer=ca, ca=True, san=None, ku="keyCertSign", **old)
    leaf_exp_inter = m.issue("leaf_exp_inter", "leaf-ei", issuer=exp_inter, san=host_san)
    exp_ca = m.issue("exp_ca", "exp-ca", ca=True, san=None, ku="keyCertSign", **old)
    leaf_exp_ca = m.issue("leaf_exp_ca", "leaf-eca", issuer=exp_ca, san=host_san)
    clientauth = m.issue("clientauth", "clientauth", issuer=ca, san=host_san, eku="clientAuth")
    anyeku = m.issue("anyeku", "anyeku", issuer=ca, san=host_san, eku="anyExtendedKeyUsage")
    serverauth = m.issue("serverauth", "serverauth", issuer=ca, san=host_san, eku="serverAuth,clientAuth")
    ku_certsign_only = m.issue("ku_certsign_only", "kucs", issuer=ca, san=host_san, ku="keyCertSign")
    noca_inter = m.issue("noca_inter", "noca-inter", issuer=ca, ca=False, san=None)
    leaf_noca = m.issue("leaf_noca", "leaf-noca", issuer=noca_inter, san=host_san)
    nobc_inter = m.issue("nobc_inter", "nobc-inter", issuer=ca, bc=False, san=None, ku="keyCertSign")
    leaf_nobc = m.issue("leaf_nobc", "leaf-nobc", issuer=nobc_inter, san=host_san)
    pl0 = m.issue("pl0", "pl0", issuer=ca, ca=True, pathlen=0, san=None, ku="keyCertSign")
    pl0b = m.issue("pl0b", "pl0b", issuer=pl0, ca=True, san=None, ku="keyCertSign")
    leaf_pl = m.issue("leaf_pl", "leaf-pl", issuer=pl0b, san=host_san)
    nosan = m.issue("nosan", "localhost", issuer=ca, san=None)
    cn_other_no_san = m.issue("cn_other", "other.test", issuer=ca, san=None)
    ip_only_san_cn = m.issue("ip_only_san_cn", "localhost", issuer=ca, san="IP:127.0.0.1")
    dns_only = m.issue("dns_only", "dns-only", issuer=ca, san="DNS:localhost")
    rsa1024 = m.issue("rsa1024", "rsa1024", issuer=ca, san=host_san, kind="1024")
    sha1 = m.issue("sha1", "sha1leaf", issuer=ca, san=host_san, md="sha1")
    leaf_ca2 = m.issue("leaf_ca2", "leaf-ca2", issuer=ca_same, san=host_san)
    nc_ca = m.issue("nc_ca", "nc-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=critical,permitted;DNS:permitted.test",))
    leaf_nc = m.issue("leaf_nc", "leaf-nc", issuer=nc_ca, san="DNS:localhost,IP:127.0.0.1")
    nc_ca_ok = m.issue("nc_ca_ok", "nc-ca-ok", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;DNS:localhost,permitted;IP:127.0.0.0/255.0.0.0",))
    leaf_nc_ok = m.issue("leaf_nc_ok", "leaf-nc-ok", issuer=nc_ca_ok, san="DNS:localhost,IP:127.0.0.1")
    nc_ip_ca = m.issue("nc_ip_ca", "nc-ip-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=excluded;IP:127.0.0.0/255.0.0.0",))
    leaf_nc_ip = m.issue("leaf_nc_ip", "leaf-nc-ip", issuer=nc_ip_ca, san="DNS:localhost,IP:127.0.0.1")
    nc_dns_ca = m.issue("nc_dns_ca", "nc-dns-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=excluded;DNS:localhost",))
    leaf_nc_dns = m.issue("leaf_nc_dns", "leaf-nc-dns", issuer=nc_dns_ca, san="DNS:localhost,IP:127.0.0.1")
    leaf_nc_old = m.issue("leaf_nc_old", "leaf-nc-old", issuer=nc_ca, san="DNS:localhost,IP:127.0.0.1", start="20000101000000Z", end="20010101000000Z")
    nc_mail_ca = m.issue("nc_mail_ca", "nc-mail-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;email:example.com",))
    leaf_nc_mail = m.issue("leaf_nc_mail", "leaf-nc-mail", issuer=nc_mail_ca, san="DNS:localhost,IP:127.0.0.1")
    leaf_nc_mail2 = m.issue("leaf_nc_mail2", "leaf-nc-mail2", issuer=nc_mail_ca, san="DNS:localhost,email:a@elsewhere.test")
    nc_sub_ca = m.issue("nc_sub_ca", "nc-sub-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;DNS:.sub.test",))
    leaf_nc_sub = m.issue("leaf_nc_sub", "leaf-nc-sub", issuer=nc_sub_ca, san="DNS:localhost")
    nc_pt_ca = m.issue("nc_pt_ca", "nc-pt-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;DNS:localhost,permitted;IP:127.0.0.0/255.0.0.0",))
    leaf_nc_cn_dots = m.issue("leaf_nc_cn_dots", "leaf.nc.test", issuer=nc_pt_ca, san="DNS:localhost,IP:127.0.0.1")
    leaf_nc_cn_nosan = m.issue("leaf_nc_cn_nosan", "localhost", issuer=nc_pt_ca, san=None)
    nc_pt2_ca = m.issue("nc_pt2_ca", "nc-pt2-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;DNS:permitted.test",))
    leaf_nc_cn_nosan2 = m.issue("leaf_nc_cn_nosan2", "localhost", issuer=nc_pt2_ca, san=None)
    leaf_nc_cn_dev = m.issue("leaf_nc_cn_dev", DEV_HOST, issuer=nc_pt2_ca, san=None)
    crit_unknown = m.issue("crit_unknown", "crit", issuer=ca, san=host_san, extra=("1.2.3.4.5=critical,ASN1:UTF8String:x",))
    wild_dev = m.issue("wild_dev", "wild-dev", issuer=ca, san="DNS:*.example-domains.test")
    wild_deep = m.issue("wild_deep", "wild-deep", issuer=ca, san="DNS:*.example.test")
    wild_partial = m.issue("wild_partial", "wild-partial", issuer=ca, san="DNS:remote-*.example-domains.test")
    wild_two = m.issue("wild_two", "wild-two", issuer=ca, san="DNS:*.test")
    dev_exact = m.issue("dev_exact", "dev-exact", issuer=ca, san="DNS:" + DEV_HOST.upper())
    cn_dev = m.issue("cn_dev", DEV_HOST, issuer=ca, san=None)
    cn_wild = m.issue("cn_wild", "*.example-domains.test", issuer=ca, san=None)

    # ---- certificates for the scenarios the mutation sweep found missing (P8-32 slice C): a verifier with the one check removed answered every scenario before
    # these as the frozen Python does, so each of these is a case where removing that check changes the answer ----
    dns_san_cn_host = m.issue("dns_san_cn_host", "localhost", issuer=ca, san="DNS:other.test")
    # signed by a CA that has the same NAME and another key, and carrying no authority key id to give that away: only the signature can tell
    leaf_badsig = m.issue("leaf_badsig", "leaf-badsig", issuer=ca_same, akid=False, san=host_san)
    inter_badsig = m.issue("inter_badsig", "Test Intermediate", issuer=ca_same, akid=False, ca=True, san=None, ku="keyCertSign")
    leaf_ib = m.issue("leaf_ib", "leaf-ib", issuer=inter_badsig, san=host_san)
    leaf_algswap = os.path.join(d, "leaf_algswap.pem")
    swap_outer_signature_algorithm(leaf[0], leaf_algswap)
    ca_nocs = m.issue("ca_nocs", "No Certsign CA", ca=True, san=None, ku="digitalSignature")
    leaf_nocs = m.issue("leaf_nocs", "leaf-nocs", issuer=ca_nocs, san=host_san)
    # one key, two certificates of one name: an expired one and a valid one (a root that was reissued)
    rk_old = m.issue("rk_old", "Rolled CA", ca=True, san=None, ku="keyCertSign", **old)
    rk_new = m.issue("rk_new", "Rolled CA", ca=True, san=None, ku="keyCertSign", key_from=rk_old[1])
    leaf_rk = m.issue("leaf_rk", "leaf-rk", issuer=rk_new, san=host_san)
    nc_ip_other = m.issue("nc_ip_other", "nc-ip-other", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=excluded;IP:10.0.0.0/255.0.0.0",))
    leaf_nc_ip_other = m.issue("leaf_nc_ip_other", "leaf-nc-ip-other", issuer=nc_ip_other, san="DNS:localhost,IP:127.0.0.1")
    nc_ip_perm_other = m.issue("nc_ip_perm_other", "nc-ip-perm-other", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;IP:10.0.0.0/255.0.0.0",))
    leaf_nc_ip_perm_other = m.issue("leaf_nc_ip_perm_other", "leaf-nc-ip-perm-other", issuer=nc_ip_perm_other, san="DNS:localhost,IP:127.0.0.1")
    # a self-issued intermediate (the same name as the root that signed it) is exempt from the root's name constraints, whatever its own names
    root_nc = m.issue("root_nc", "Root NC", ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;DNS:localhost,permitted;IP:127.0.0.0/255.0.0.0",))
    si = m.issue("si", "Root NC", issuer=root_nc, ca=True, san="DNS:evil.test", ku="keyCertSign")
    leaf_si = m.issue("leaf_si", "leaf-si", issuer=si, san="DNS:localhost,IP:127.0.0.1")
    # constraints of a type iris does not evaluate (a URI, a directory name): refused, never accepted, even where OpenSSL accepts (KNOWN_DIFFERENCES in the test)
    nc_uri_ca = m.issue("nc_uri_ca", "nc-uri-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;URI:.permitted.test",))
    leaf_nc_uri = m.issue("leaf_nc_uri", "leaf-nc-uri", issuer=nc_uri_ca, san="DNS:localhost,IP:127.0.0.1,URI:http://a.permitted.test/")
    nc_dn_ca = m.issue("nc_dn_ca", "nc-dn-ca", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("nameConstraints=permitted;dirName:nc_dn", "[nc_dn]", "CN=leaf-nc-dn"))
    leaf_nc_dn = m.issue("leaf_nc_dn", "leaf-nc-dn", issuer=nc_dn_ca, san="DNS:localhost,IP:127.0.0.1")


    # ---- certificates for the checks the security audit (P8-32 round 2, F3 and 5 to 10) found missing ----
    ca_pair = (ca[0], ca[1])
    host_leaf_ext = ["basicConstraints=CA:FALSE", "subjectAltName=" + host_san, "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"]
    # F3: a TRUSTED CERTIFICATE block carries the trust and reject lists of OpenSSL's own store, and the store applies them to the anchor
    trusted_reject = trusted_variant(ca[0], os.path.join(d, "trusted-reject-serverauth.pem"), "-addreject", "serverAuth")
    trusted_reject_any = trusted_variant(ca[0], os.path.join(d, "trusted-reject-any.pem"), "-addreject", "anyExtendedKeyUsage")
    trusted_reject_client = trusted_variant(ca[0], os.path.join(d, "trusted-reject-clientauth.pem"), "-addreject", "clientAuth")
    trusted_client_only = trusted_variant(ca[0], os.path.join(d, "trusted-clientauth-only.pem"), "-addtrust", "clientAuth")
    trusted_server = trusted_variant(ca[0], os.path.join(d, "trusted-serverauth.pem"), "-addtrust", "serverAuth")
    trusted_any = trusted_variant(ca[0], os.path.join(d, "trusted-any.pem"), "-addtrust", "anyExtendedKeyUsage")
    trusted_both = trusted_variant(ca[0], os.path.join(d, "trusted-both.pem"), "-addtrust", "serverAuth", "-addreject", "serverAuth")
    trusted_plain = trusted_variant(ca[0], os.path.join(d, "trusted-plain.pem"))
    trusted_inter = trusted_variant(inter[0], os.path.join(d, "trusted-inter-serverauth.pem"), "-addtrust", "serverAuth")
    hashed_trusted_reject = m.hashed_dir("hashed-trusted-reject", trusted_reject)
    # 6: a leaf whose key carries explicit EC parameters
    explicit_key = os.path.join(d, "leaf_explicit.key")
    from tls_certs import run as _run
    _run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-param_enc", "explicit", "-out", explicit_key)
    leaf_explicit = (sign_csr(d, "leaf_explicit", "/CN=leaf-explicit", ca_pair, host_leaf_ext, explicit_key), explicit_key)
    # 7: the algorithm named inside the signed part and the one named outside it disagree, and the signature is the CA's over that signed part
    leaf_inner = os.path.join(d, "leaf_inner.pem")
    change_inner_signature_algorithm(leaf[0], leaf_inner, ca[1], d)
    # 8: a proxy certificate (a proxyCertInfo extension) as an INTERMEDIATE: no OpenSSL server can be made to serve a proxy certificate as its own leaf (the
    # frozen Python's `load_cert_chain` refuses it), so the leaf case is `tests/tls_leaf_shapes.rs`'s, on a rustls server of its own
    proxy_inter = m.issue("proxy_inter", "proxy-inter", issuer=ca, ca=True, san=None, ku="keyCertSign", extra=("proxyCertInfo=critical,language:id-ppl-anyLanguage",))
    leaf_pi = m.issue("leaf_pi", "leaf-pi", issuer=proxy_inter, san=host_san)
    # 9: an e-mail address in the SUBJECT, against an e-mail name constraint
    mail_key_out = m.key("leaf_mail_out")
    mail_key_in = m.key("leaf_mail_in")
    nc_mail_pair = (nc_mail_ca[0], nc_mail_ca[1])
    mail_ext = ["basicConstraints=CA:FALSE", "subjectAltName=DNS:localhost", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"]
    leaf_mail_out = (sign_csr(d, "leaf_mail_out", "/CN=leaf-mail-out/emailAddress=a@elsewhere.test", nc_mail_pair, mail_ext, mail_key_out), mail_key_out)
    leaf_mail_in = (sign_csr(d, "leaf_mail_in", "/CN=leaf-mail-in/emailAddress=a@example.com", nc_mail_pair, mail_ext, mail_key_in), mail_key_in)
    # 10: a certificate that names itself as its issuer, with an EC key, signed by an RSA key of the same name (a root rolled over to a new key type)
    roll_rsa = m.issue("roll_rsa", "Roll CA", ca=True, san=None, ku="keyCertSign", kind="rsa", akid=False)
    roll_key = m.key("roll_ec")
    roll_ec = (sign_csr(d, "roll_ec", "/CN=Roll CA", (roll_rsa[0], roll_rsa[1]), ["basicConstraints=critical,CA:TRUE", "keyUsage=keyCertSign", "subjectKeyIdentifier=hash", "authorityKeyIdentifier=none"], roll_key), roll_key)
    leaf_roll = m.issue("leaf_roll", "leaf-roll", issuer=roll_ec, san=host_san)

    cafile = m.bundle("ca.pem.bundle", ca[0])
    inter_only = m.bundle("inter-only.pem", inter[0])
    both = m.bundle("both.pem", other_ca[0], ca[0])
    keyed = m.bundle("ca-and-key.pem", ca[0], ca[1])
    junk = os.path.join(d, "junk.pem")
    with open(junk, "w") as f:
        f.write("this is not a certificate\n")
    badblock = os.path.join(d, "badblock.pem")
    with open(badblock, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    hashed = m.hashed_dir("hashed", ca[0])
    mishashed = os.path.join(d, "mishashed")
    os.makedirs(mishashed)
    with open(mishashed + "/ca.pem", "w") as f, open(ca[0]) as g:
        f.write(g.read())
    hashed_two = m.hashed_dir("hashed-two", other_ca[0], ca[0])

    def env_ca(file=None, dir=NOWHERE):
        return {"SSL_CERT_FILE": file if file is not None else NOWHERE, "SSL_CERT_DIR": dir}

    def add(name, behaviour, chain, key, env=None, host="localhost", scheme="https", timeout=2.0, bind="127.0.0.1", ctxkw=None, sandbox_to=None, url_host=None, path="/", ca_file=None):
        ctx = None
        if behaviour not in ("drop", "reset", "silent", "plain400", "garbage", "plain200"):
            ctx = tls_context(m.bundle("srv-%s.pem" % name, *chain), key, **(ctxkw or {}))
        ls = listener(bind)
        keep.append(ls)
        serve_forever(ls, handler_for(behaviour, ctx))
        port = ls.getsockname()[1]
        h = "[%s]" % host if ":" in host else host
        sc = {"name": name, "url": "%s://%s:%d%s" % (scheme, url_host or h, port, path), "env": env if env is not None else env_ca(ca[0]), "timeout": timeout}
        if sandbox_to:
            sc["sandbox"] = {"name": "sbx" + str(len(out)), "port": port, "connect": "127.0.0.1", "ca_file": sandbox_to}
            sc["url"] = "%s://%s:%d%s" % (scheme, host, port, path)
        out.append(sc)
        return sc

    ok = lambda name, c, **kw: add(name, "http200", [c[0]], c[1], **kw)

    # ---- the verdicts, system-store form (trust by SSL_CERT_FILE) ----
    ok("healthy", leaf)
    ok("healthy-ip", leaf, host="127.0.0.1")
    ok("healthy-ipv6", leaf, host="::1", bind="::1")
    ok("healthy-rsa", leaf_rsa)
    ok("healthy-uppercase-scheme-and-host", leaf, scheme="HTTPS", host="LOCALHOST")
    add("healthy-view-source", "http200", [leaf[0]], leaf[1], url_host="localhost", scheme="view-source:https")
    add("healthy-path-and-query", "http200", [leaf[0]], leaf[1], path="/a/b?c=d#frag")
    add("healthy-via-intermediate", "http200", [leaf_i[0], inter[0]], leaf_i[1])
    add("healthy-intermediate-and-root-sent", "http200", [leaf_i[0], inter[0], ca[0]], leaf_i[1])
    add("healthy-trusted-root-sent-extra-junk-first", "http200", [leaf_i[0], other_ca[0], inter[0]], leaf_i[1])
    add("503", "http503", [leaf[0]], leaf[1])
    add("100-continue", "tls_100", [leaf[0]], leaf[1])
    ok("no-trust-at-all", leaf, env=env_ca(None))
    ok("system-store-default-env-unset", leaf, env={"SSL_CERT_FILE": None, "SSL_CERT_DIR": None})
    ok("trust-by-file-only-dir-unset-still-reads-system-dir", leaf, env={"SSL_CERT_FILE": ca[0], "SSL_CERT_DIR": None})
    ok("trust-by-hashed-dir", leaf, env={"SSL_CERT_FILE": NOWHERE, "SSL_CERT_DIR": hashed})
    ok("trust-by-dir-list-second-entry", leaf, env={"SSL_CERT_FILE": NOWHERE, "SSL_CERT_DIR": NOWHERE + ":" + hashed + ":"})
    ok("trust-by-dir-two-certs-one-hash-name", leaf, env={"SSL_CERT_FILE": NOWHERE, "SSL_CERT_DIR": hashed_two})
    ok("trust-by-unhashed-dir-is-no-trust", leaf, env={"SSL_CERT_FILE": NOWHERE, "SSL_CERT_DIR": mishashed})
    ok("trust-file-with-two-certs", leaf, env=env_ca(both))
    ok("trust-file-with-a-key-after-the-cert", leaf, env=env_ca(keyed))
    ok("trust-file-is-junk", leaf, env=env_ca(junk))
    ok("trust-file-has-a-bad-block", leaf, env=env_ca(badblock))
    ok("trust-file-env-empty-means-no-file", leaf, env={"SSL_CERT_FILE": "", "SSL_CERT_DIR": NOWHERE})
    ok("trust-wrong-ca", leaf, env=env_ca(other_ca[0]))
    ok("trust-the-leaf-itself-signed-by-an-untrusted-ca", leaf, env=env_ca(leaf[0]))
    ok("trust-the-leaf-and-the-ca", leaf, env=env_ca(m.bundle("leaf-and-ca.pem", leaf[0], ca[0])))
    ok("trust-ca-with-same-name-other-key", leaf_ca2, env=env_ca(ca[0]))
    add("intermediate-not-sent", "http200", [leaf_i[0]], leaf_i[1])
    add("intermediate-sent-root-unknown", "http200", [leaf_i[0], inter[0]], leaf_i[1], env=env_ca(None))
    add("intermediate-and-root-sent-root-unknown", "http200", [leaf_i[0], inter[0], ca[0]], leaf_i[1], env=env_ca(None))
    add("only-the-intermediate-is-trusted", "http200", [leaf_i[0], inter[0]], leaf_i[1], env=env_ca(inter_only))
    add("only-the-intermediate-is-trusted-not-sent", "http200", [leaf_i[0]], leaf_i[1], env=env_ca(inter_only))
    ok("self-signed-ca-true", ss_true, env=env_ca(None))
    ok("self-signed-ca-false", ss_false, env=env_ca(None))
    ok("self-signed-ca-true-pinned", ss_true, env=env_ca(ss_true[0]))
    ok("self-signed-ca-false-pinned", ss_false, env=env_ca(ss_false[0]))
    ok("self-signed-ku-no-certsign-pinned", ss_ku, env=env_ca(ss_ku[0]))
    ok("self-signed-ku-certsign-pinned", ss_certsign, env=env_ca(ss_certsign[0]))
    ok("self-signed-pinned-other-self-signed", ss_true, env=env_ca(ss_false[0]))
    ok("self-signed-pinned-same-name-other-key", ss_same1, env=env_ca(ss_same2[0]))
    ok("self-signed-expired", ss_expired, env=env_ca(None))
    ok("self-signed-expired-pinned", ss_expired, env=env_ca(ss_expired[0]))
    ok("self-signed-not-yet-valid-pinned", ss_future, env=env_ca(ss_future[0]))
    ok("expired", expired)
    ok("not-yet-valid", future_leaf)
    ok("wrong-name", wrongname)
    ok("wrong-name-ip", wrongname, host="127.0.0.1")
    ok("expired-and-wrong-name-name-wins", exp_wrong)
    add("expired-intermediate", "http200", [leaf_exp_inter[0], exp_inter[0]], leaf_exp_inter[1])
    add("expired-root", "http200", [leaf_exp_ca[0]], leaf_exp_ca[1], env=env_ca(exp_ca[0]))
    ok("client-auth-only-eku", clientauth)
    ok("any-eku-is-not-server-auth", anyeku)
    ok("server-and-client-eku", serverauth)
    ok("key-usage-certsign-only", ku_certsign_only)
    add("intermediate-is-not-a-ca", "http200", [leaf_noca[0], noca_inter[0]], leaf_noca[1])
    add("intermediate-has-no-basic-constraints", "http200", [leaf_nobc[0], nobc_inter[0]], leaf_nobc[1])
    add("path-length-exceeded", "http200", [leaf_pl[0], pl0b[0], pl0[0]], leaf_pl[1])
    ok("no-san-cn-matches", nosan)
    ok("no-san-cn-matches-ip-host-is-a-mismatch", nosan, host="127.0.0.1")
    ok("no-san-cn-differs", cn_other_no_san)
    ok("ip-only-san-dns-host-falls-back-to-cn", ip_only_san_cn)
    ok("dns-san-only-ip-host", dns_only, host="127.0.0.1")
    ok("rsa-1024-leaf", rsa1024, ctxkw={"weak": True})
    ok("sha1-signed-leaf", sha1, ctxkw={"weak": True})
    add("name-constraints-excluding-the-host", "http200", [leaf_nc[0], nc_ca[0]], leaf_nc[1])
    add("name-constraints-permitting-the-host", "http200", [leaf_nc_ok[0], nc_ca_ok[0]], leaf_nc_ok[1])
    ok("unknown-critical-extension", crit_unknown)
    add("name-constraints-cn-with-dots-and-san-dns", "http200", [leaf_nc_cn_dots[0], nc_pt_ca[0]], leaf_nc_cn_dots[1])
    add("name-constraints-cn-only-matching-host", "http200", [leaf_nc_cn_nosan[0], nc_pt_ca[0]], leaf_nc_cn_nosan[1])
    add("name-constraints-cn-only-outside-permitted", "http200", [leaf_nc_cn_nosan2[0], nc_pt2_ca[0]], leaf_nc_cn_nosan2[1])
    add("name-constraints-excluding-the-ip", "http200", [leaf_nc_ip[0], nc_ip_ca[0]], leaf_nc_ip[1], host="127.0.0.1")
    add("name-constraints-excluding-the-dns-name", "http200", [leaf_nc_dns[0], nc_dns_ca[0]], leaf_nc_dns[1])
    add("name-constraints-and-expired", "http200", [leaf_nc_old[0], nc_ca[0]], leaf_nc_old[1])
    add("name-constraints-email-only-leaf-has-none", "http200", [leaf_nc_mail[0], nc_mail_ca[0]], leaf_nc_mail[1])
    add("name-constraints-email-only-leaf-has-one", "http200", [leaf_nc_mail2[0], nc_mail_ca[0]], leaf_nc_mail2[1])
    add("name-constraints-subdomain-only", "http200", [leaf_nc_sub[0], nc_sub_ca[0]], leaf_nc_sub[1])
    # ---- the scenarios the mutation sweep found missing (P8-32 slice C) ----
    ok("a-dns-name-in-the-san-means-the-cn-is-not-consulted", dns_san_cn_host)
    ok("signature-by-another-key-of-the-same-name", leaf_badsig)
    add("intermediate-signature-by-another-key-of-the-same-name", "http200", [leaf_ib[0], inter_badsig[0]], leaf_ib[1])
    add("outer-signature-algorithm-is-not-the-one-that-signed", "http200", [leaf_algswap], leaf[1])
    ok("ca-without-keycertsign-is-an-invalid-ca", leaf_nocs, env=env_ca(ca_nocs[0]))
    ok("two-trusted-certificates-for-one-key-the-expired-one-first", leaf_rk, env=env_ca(m.bundle("rolled-old-first.pem", rk_old[0], rk_new[0])))
    ok("two-trusted-certificates-for-one-key-the-valid-one-first", leaf_rk, env=env_ca(m.bundle("rolled-new-first.pem", rk_new[0], rk_old[0])))
    ok("the-only-trusted-certificate-for-the-key-is-expired", leaf_rk, env=env_ca(rk_old[0]))
    add("name-constraints-excluding-another-ip-range", "http200", [leaf_nc_ip_other[0], nc_ip_other[0]], leaf_nc_ip_other[1], host="127.0.0.1")
    add("name-constraints-permitting-another-ip-range", "http200", [leaf_nc_ip_perm_other[0], nc_ip_perm_other[0]], leaf_nc_ip_perm_other[1], host="127.0.0.1")
    add("name-constraints-self-issued-intermediate-is-exempt", "http200", [leaf_si[0], si[0]], leaf_si[1], env=env_ca(root_nc[0]))
    add("name-constraints-uri-inside-permitted", "http200", [leaf_nc_uri[0], nc_uri_ca[0]], leaf_nc_uri[1])
    add("name-constraints-dirname-inside-permitted", "http200", [leaf_nc_dn[0], nc_dn_ca[0]], leaf_nc_dn[1])


    # ---- the checks the security audit found missing (P8-32 round 2) ----
    ok("trusted-certificate-block-rejecting-serverauth", leaf, env=env_ca(trusted_reject))
    ok("trusted-certificate-block-rejecting-any-eku", leaf, env=env_ca(trusted_reject_any))
    ok("trusted-certificate-block-rejecting-another-purpose", leaf, env=env_ca(trusted_reject_client))
    ok("trusted-certificate-block-trusting-clientauth-only", leaf, env=env_ca(trusted_client_only))
    ok("trusted-certificate-block-trusting-serverauth", leaf, env=env_ca(trusted_server))
    ok("trusted-certificate-block-trusting-any-eku", leaf, env=env_ca(trusted_any))
    ok("trusted-certificate-block-trusting-and-rejecting-serverauth", leaf, env=env_ca(trusted_both))
    ok("trusted-certificate-block-with-no-settings", leaf, env=env_ca(trusted_plain))
    ok("trusted-certificate-block-in-a-hashed-dir-rejecting-serverauth", leaf, env={"SSL_CERT_FILE": NOWHERE, "SSL_CERT_DIR": hashed_trusted_reject})
    add("trusted-certificate-block-of-an-intermediate-trusting-serverauth", "http200", [leaf_i[0]], leaf_i[1], env=env_ca(trusted_inter))
    ok("leaf-with-explicit-ec-parameters", leaf_explicit)
    add("inner-and-outer-signature-algorithms-differ", "http200", [leaf_inner], leaf[1])
    add("proxy-certificate-as-an-intermediate", "http200", [leaf_pi[0], proxy_inter[0]], leaf_pi[1])
    add("name-constraints-email-in-the-subject-outside-permitted", "http200", [leaf_mail_out[0], nc_mail_ca[0]], leaf_mail_out[1])
    add("name-constraints-email-in-the-subject-inside-permitted", "http200", [leaf_mail_in[0], nc_mail_ca[0]], leaf_mail_in[1])
    add("self-issued-anchor-signed-by-a-key-of-another-type", "http200", [leaf_roll[0]], leaf_roll[1], env=env_ca(roll_ec[0]))

    # ---- the checks the round 3 mutation re-run found no scenario for ----
    # a hashed directory reads the trust and reject lists after a CERTIFICATE label too (`PEM_read_bio_X509_AUX`); a FILE reads them only after TRUSTED CERTIFICATE
    labelled_reject = relabel(trusted_reject, os.path.join(d, "certificate-label-reject.pem"))
    hashed_labelled_reject = m.hashed_dir("hashed-labelled-reject", labelled_reject)
    ok("certificate-label-with-a-reject-list-in-a-hashed-dir", leaf, env={"SSL_CERT_FILE": NOWHERE, "SSL_CERT_DIR": hashed_labelled_reject})
    ok("certificate-label-with-a-reject-list-in-a-file", leaf, env=env_ca(labelled_reject))
    # a trust or reject list that is not a list of object identifiers, and an element of the settings that no field is: the block is unreadable
    ok("trusted-certificate-block-whose-trust-list-holds-an-integer", leaf, env=env_ca(with_aux(ca[0], os.path.join(d, "trusted-bad-list.pem"), der_wrap(0x30, der_wrap(0x30, der_wrap(0x02, b"\x01"))))))
    ok("trusted-certificate-block-with-an-unknown-setting", leaf, env=env_ca(with_aux(ca[0], os.path.join(d, "trusted-unknown-setting.pem"), der_wrap(0x30, der_wrap(0x02, b"\x05")))))
    ok("trusted-certificate-block-with-a-good-trust-list-after-a-plain-block", leaf, env=env_ca(m.bundle("plain-then-trusted.pem", ca[0], with_aux(ca[0], os.path.join(d, "trusted-ok-list.pem"), der_wrap(0x30, der_wrap(0x30, oid_list("2b06010505070301")))))))
    # the subject's emailAddress, as a UTF8String: OpenSSL cannot compare it with an e-mail constraint (`unsupported name syntax`)
    leaf_mail_utf8 = change_subject_email_to_utf8(leaf_mail_in[0], os.path.join(d, "leaf_mail_utf8.pem"), nc_mail_ca[1], d)
    add("name-constraints-email-in-the-subject-is-not-an-ia5string", "http200", [leaf_mail_utf8, nc_mail_ca[0]], leaf_mail_in[1])
    # a self-issued anchor signed with RSASSA-PSS and one signed with Ed25519: each algorithm fits its own key type
    from tls_certs import run as _run3
    pss_key, pss_pem = os.path.join(d, "pss_root.key"), os.path.join(d, "pss_root.pem")
    _run3("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", pss_key, "-out", pss_pem, "-days", "3650", "-subj", "/CN=pss-root", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash")
    leaf_pss = m.issue("leaf_pss", "leaf-pss", issuer=(pss_pem, pss_key), san=host_san)
    add("self-issued-anchor-signed-with-rsa-pss", "http200", [leaf_pss[0]], leaf_pss[1], env=env_ca(pss_pem))
    ed_key, ed_pem = os.path.join(d, "ed_root.key"), os.path.join(d, "ed_root.pem")
    _run3("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", ed_key, "-out", ed_pem, "-days", "3650", "-subj", "/CN=ed-root",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash")
    ed_leaf_key = m.key("leaf_ed")
    ed_leaf_csr, ed_leaf_ext, ed_leaf_pem = (os.path.join(d, "leaf_ed." + x) for x in ("csr", "ext", "pem"))
    _run3("openssl", "req", "-new", "-key", ed_leaf_key, "-subj", "/CN=leaf-ed", "-out", ed_leaf_csr)
    open(ed_leaf_ext, "w").write("[ext]\nbasicConstraints=CA:FALSE\nsubjectAltName=" + host_san + "\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    _run3("openssl", "x509", "-req", "-in", ed_leaf_csr, "-CA", ed_pem, "-CAkey", ed_key, "-set_serial", "7001", "-days", "3650", "-extfile", ed_leaf_ext, "-extensions", "ext", "-out", ed_leaf_pem)
    add("self-issued-anchor-signed-with-ed25519", "http200", [ed_leaf_pem], ed_leaf_key, env=env_ca(ed_pem))

    # ---- the pinned sandbox form: only the declared file is trusted, the connect goes to the IP, the name is the remote host's ----
    def sbx(name, c, ca_file, **kw):
        add(name, "http200", [c[0]], c[1], sandbox_to=ca_file, host=DEV_HOST, env=env_ca(ca[0]), **kw)
    sbx("sandbox-healthy-ca", leaf, ca[0])
    sbx("sandbox-system-store-is-never-read", leaf, other_ca[0])
    sbx("sandbox-pinned-self-signed-ca-true", ss_true, ss_true[0])
    sbx("sandbox-pinned-self-signed-ca-false", ss_false, ss_false[0])
    sbx("sandbox-pinned-wrong-file", ss_true, ss_false[0])
    sbx("sandbox-pinned-same-name-other-key", ss_same1, ss_same2[0])
    sbx("sandbox-wrong-name", wrongname, ca[0])
    sbx("sandbox-wildcard-covers-the-host", wild_dev, ca[0])
    sbx("sandbox-wildcard-of-another-domain", wild_deep, ca[0])
    sbx("sandbox-partial-wildcard-is-refused", wild_partial, ca[0])
    sbx("sandbox-two-label-wildcard-is-a-literal", wild_two, ca[0])
    sbx("sandbox-exact-name-in-capitals", dev_exact, ca[0])
    sbx("sandbox-cn-fallback", cn_dev, ca[0])
    sbx("sandbox-cn-wildcard-fallback", cn_wild, ca[0])
    add("sandbox-name-constraints-cn-only-dotted-outside-permitted", "http200", [leaf_nc_cn_dev[0], nc_pt2_ca[0]], leaf_nc_cn_dev[1], sandbox_to=ca[0], host=DEV_HOST, env=env_ca(ca[0]))
    sbx("sandbox-expired", expired, ca[0])
    sbx("sandbox-ca-file-is-junk", ss_true, junk)
    sbx("sandbox-ca-file-has-a-bad-block", ss_true, badblock)
    sbx("sandbox-ca-file-holds-the-cert-and-a-key", leaf, keyed)
    sbx("sandbox-trust-file-with-two-certs", leaf, both)
    sbx("sandbox-pinned-self-signed-expired", ss_expired, ss_expired[0])

    # ---- what a server does instead of a certificate ----
    for beh, label in (("drop", "handshake-dropped"), ("reset", "handshake-reset"), ("plain400", "plain-http-answer-on-the-https-port"),
                       ("garbage", "garbage-on-the-https-port"), ("plain200", "plain-http-200-on-the-https-port")):
        add(label, beh, [leaf[0]], leaf[1])
    add("handshake-silent-times-out", "silent", [leaf[0]], leaf[1], timeout=1.0)
    add("tls-then-silent-times-out", "tls_silent", [leaf[0]], leaf[1], timeout=1.0)
    add("tls-then-close", "tls_close", [leaf[0]], leaf[1])
    add("tls-then-garbage-status", "tls_garbage", [leaf[0]], leaf[1])
    add("no-shared-cipher", "http200", [leaf_rsa[0]], leaf_rsa[1], ctxkw={"max12": True, "ciphers": "ECDHE-ECDSA-AES128-GCM-SHA256"})
    add("tls-1-1-only-server", "http200", [leaf[0]], leaf[1], ctxkw={"old": True})
    add("client-certificate-required-tls13", "http200", [leaf[0]], leaf[1], ctxkw={"client_ca": ca[0]})
    add("client-certificate-required-tls12", "http200", [leaf[0]], leaf[1], ctxkw={"client_ca": ca[0], "max12": True})
    # the reverse: an http target at a TLS port, and https at a server that is plain http
    add("http-spoken-to-a-tls-port", "http200", [leaf[0]], leaf[1], scheme="http")
    add("http-spoken-to-a-tls-port-that-drops", "drop", [leaf[0]], leaf[1], scheme="http")
    add("http-spoken-to-a-plain-server", "plain200", [leaf[0]], leaf[1], scheme="http")
    add("http-spoken-to-a-server-that-answers-garbage", "garbage", [leaf[0]], leaf[1], scheme="http")
    add("http-spoken-to-a-silent-server-times-out", "silent", [leaf[0]], leaf[1], scheme="http", timeout=1.0)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    out.append({"name": "connection-refused", "url": "https://127.0.0.1:%d/" % closed_port, "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "connection-refused-http", "url": "http://127.0.0.1:%d/" % closed_port, "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "name-does-not-resolve", "url": "https://no-such-host.invalid:443/", "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "no-host", "url": "https:///x", "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "malformed-port", "url": "https://localhost:99999/", "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "control-character-in-the-host", "url": "https://ev il,host/", "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "control-character-in-the-path", "url": "https://localhost:%d/a%sb" % (closed_port, "\x01"), "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "non-ascii-in-the-path", "url": "https://localhost:%d/caf\u00e9" % closed_port, "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "view-source-of-a-file", "url": "view-source:file:///x", "env": env_ca(ca[0]), "timeout": 2.0})

    # a plain HTTP server for https to find (a real `http.server`, not this script's own handler)
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    hs = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=hs.serve_forever, daemon=True).start()
    keep.append(hs)
    out.append({"name": "https-at-a-real-plain-http-server", "url": "https://127.0.0.1:%d/" % hs.server_address[1], "env": env_ca(ca[0]), "timeout": 2.0})
    out.append({"name": "http-at-a-real-plain-http-server", "url": "http://127.0.0.1:%d/" % hs.server_address[1], "env": env_ca(ca[0]), "timeout": 2.0})
    return out, keep, d


def main(argv):
    mode, root = argv[1], argv[2]
    if mode == "serve":
        scenarios, keep, d = build(root)
        sys.stdout.write(json.dumps({"scenarios": scenarios, "dir": d}) + "\n")
        sys.stdout.flush()
        sys.stdin.read()
        shutil.rmtree(d, ignore_errors=True)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
