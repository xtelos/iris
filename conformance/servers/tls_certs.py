"""Certificates for TLS fixtures, made with the `openssl` command line tool and nothing else (P8-32).

The tool is REQUIRED: a caller that cannot run `openssl` gets the `RuntimeError` it raises, never a silent skip, because a TLS
test that did not make its certificate has proved nothing. `openssl ca` is used (not `req -x509`) because it takes an explicit
start and end date, which an expired and a not-yet-valid certificate need and `req -x509 -days` cannot say.

No key made here is a secret: each lives in a temporary directory the caller removes.
"""
import os
import subprocess
import textwrap


def run(*argv, cwd=None):
    r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError("%s failed (%d): %s" % (" ".join(argv[:3]), r.returncode, r.stderr.strip()[-400:]))
    return r.stdout


class Maker:
    """One directory of keys and certificates. `issue` returns `(cert_pem_path, key_pem_path)`."""

    def __init__(self, directory):
        self.d = directory
        os.makedirs(directory, exist_ok=True)
        open(os.path.join(directory, "index.txt"), "w").close()
        with open(os.path.join(directory, "serial"), "w") as f:
            f.write("1000\n")

    def key(self, name, kind="ec"):
        path = os.path.join(self.d, name + ".key")
        if kind == "ec":
            run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path)
        else:
            run("openssl", "genrsa", "-out", path, str(int(kind)) if str(kind).isdigit() else "2048")
        return path

    def issue(self, name, subject, issuer=None, start="20200101000000Z", end="20990101000000Z",
              san="DNS:localhost,IP:127.0.0.1", ca=False, pathlen=None, eku=None, ku=None, kind="ec",
              bc=True, md="sha256", extra=(), akid=True, key_from=None):
        """A certificate named `subject` (the CN). `issuer` is `(cert, key)` of the signer, or None for self-signed.

        `san` is the subjectAltName value or None for none; `ca` and `pathlen` make basicConstraints; `kind` is `ec`, `rsa`
        or a bit length for RSA (`1024`); `extra` is more `[ext]` lines (`nameConstraints=...`); `akid=False` leaves out the
        authority key identifier (a certificate that names no key for its issuer is checked by signature, not by key id);
        `key_from` is the key file of an earlier certificate, to make a second certificate for the SAME key (another validity).
        """
        key = key_from or self.key(name, kind)
        csr = os.path.join(self.d, name + ".csr")
        run("openssl", "req", "-new", "-key", key, "-subj", "/CN=%s" % subject, "-out", csr)
        ext = ["[ext]"]
        if bc:
            value = "critical,CA:TRUE" if ca else "CA:FALSE"
            if ca and pathlen is not None:
                value += ",pathlen:%d" % pathlen
            ext.append("basicConstraints=%s" % value)
        if san:
            ext.append("subjectAltName=%s" % san)
        if eku:
            ext.append("extendedKeyUsage=%s" % eku)
        if ku:
            ext.append("keyUsage=%s" % ku)
        ext.append("subjectKeyIdentifier=hash")
        # `openssl ca` adds an authority key identifier of its own unless told `none`
        ext.append("authorityKeyIdentifier=keyid" if akid else "authorityKeyIdentifier=none")
        ext.extend(extra)
        cfg = os.path.join(self.d, name + ".cnf")
        with open(cfg, "w") as f:
            f.write(textwrap.dedent("""\
                [ca]
                default_ca=CA_default
                [CA_default]
                dir=%s
                database=%s/index.txt
                new_certs_dir=%s
                serial=%s/serial
                default_md=%s
                policy=pol
                unique_subject=no
                copy_extensions=none
                [pol]
                commonName=supplied
                """) % (self.d, self.d, self.d, self.d, md) + "\n".join(ext) + "\n")
        out = os.path.join(self.d, name + ".pem")
        common = ["-batch", "-config", cfg, "-in", csr, "-startdate", start, "-enddate", end,
                  "-extensions", "ext", "-notext", "-out", out]
        if issuer is None:
            run("openssl", "ca", "-selfsign", "-keyfile", key, *common)
        else:
            run("openssl", "ca", "-cert", issuer[0], "-keyfile", issuer[1], *common)
        return out, key

    def bundle(self, name, *pems):
        """A PEM file holding `pems` in order (a chain a server sends, or a trust file)."""
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            for p in pems:
                with open(p) as g:
                    f.write(g.read())
        return path

    def hashed_dir(self, name, *pems):
        """A hashed certificate directory (`<hash>.0` links), as `openssl rehash` makes it."""
        path = os.path.join(self.d, name)
        os.makedirs(path, exist_ok=True)
        for i, p in enumerate(pems):
            target = os.path.join(path, "cert%d.pem" % i)
            with open(p) as g, open(target, "w") as f:
                f.write(g.read())
        run("openssl", "rehash", path)
        return path
