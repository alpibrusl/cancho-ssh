"""The servers the client is judged by (`docs/client.md` section 8): Dropbear's, asyncssh's, paramiko's and, where it is
installed, OpenSSH's `sshd`, each started on a free port of 127.0.0.1 with an Ed25519 host key of its own.

    with Dropbear(dir) as s:      # or Asyncssh(dir, kex=..., ciphers=...), Paramiko(dir, ...), Openssh(dir)
        s.port, s.host_public (32 bytes), s.known_hosts (a file naming it), s.name

None of them is this package's code. A server that is not installed raises `Missing`. Given `user_public` (32 bytes),
a server lets that key log in as `s.user` and run commands by the shell; given `banner` (bytes), it sends it before
the login. `s.logins` is False where it cannot: Dropbear reads the key from the home directory of the user it runs
as, so it is run in a mount namespace of its own with a directory of the test's bound over that home, which needs
root and a container that lets root make one (CI's is given the capability); else it is started for the key exchange
only. Nothing else needs root, and no
file outside the test's directory is written.
"""
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


class Missing(Exception):
    pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ed25519_key(path):
    """A new Ed25519 key in OpenSSH's format at `path`, `path`.pub beside it; answers the 32-byte public key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    key = ed25519.Ed25519PrivateKey.generate()
    # A certificate of an earlier key of this path is not this key's (asyncssh would load it beside the key).
    if os.path.exists(path + "-cert.pub"):
        os.remove(path + "-cert.pub")
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    os.chmod(path, 0o600)
    public = key.public_key()
    with open(path + ".pub", "wb") as f:
        f.write(public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" test\n")
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_line(public):
    import base64
    import struct
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + public
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def wait_port(port, process, log, timeout=10):
    deadline = time.time() + timeout
    while True:
        if process.poll() is not None:
            raise RuntimeError("the server ended before it listened:\n" + log())
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            if time.time() > deadline:
                raise RuntimeError("the server did not listen:\n" + log())
            time.sleep(0.05)


class Base:
    name = "?"

    def __init__(self, workdir=None, user_public=None, banner=None, authorized_text=None, trusted_ca=None, host_cert=None):
        self.own_dir = workdir is None
        # Slice d (cancho-os docs/ssh-certificates.md 7.4): a host certificate of the server's key, made by
        # `ssh-keygen -s`: a dict with `ca` (the CA's private key file), `principals`, and optionally `validity` and
        # `user` (a user certificate, presented as a host's).
        self.host_cert = host_cert
        # Slice 7: the `authorized_keys` file's text as given (a `cert-authority` line), and OpenSSH's
        # `TrustedUserCAKeys` line.
        self.authorized_text = authorized_text
        self.trusted_ca = trusted_ca
        self.dir = workdir or tempfile.mkdtemp(prefix="cancho-ssh-server-")
        self.port = free_port()
        self.process = None
        self.user_public = user_public
        self.banner = banner
        self.user = pwd.getpwuid(os.geteuid()).pw_name
        self.logins = user_public is not None or authorized_text is not None or trusted_ca is not None

    def sign_host(self, key):
        """The host certificate `host_cert` asks for, of the key at `key`; the path of its `-cert.pub`, or None."""
        if not self.host_cert:
            return None
        spec = self.host_cert
        args = ["ssh-keygen", "-q", "-s", spec["ca"], "-I", "host:test", "-n", spec["principals"],
                "-V", spec.get("validity", "-1m:+1h"), "-z", "9"]
        if not spec.get("user"):
            args.append("-h")
        subprocess.run(args + [key + ".pub"], check=True, capture_output=True)
        return key + "-cert.pub"

    def write_file(self, name, data):
        path = os.path.join(self.dir, self.name + "." + name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def authorized(self):
        """An `authorized_keys` file with the user's key, or with none; or with the text given."""
        if self.authorized_text is not None:
            return self.write_file("authorized_keys", self.authorized_text.encode())
        line = (key_line(self.user_public) + "\n").encode() if self.user_public else b""
        return self.write_file("authorized_keys", line)

    def log(self):
        try:
            with open(self.log_path, "rb") as f:
                return f.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def write_known_hosts(self):
        self.known_hosts = os.path.join(self.dir, self.name + ".known_hosts")
        with open(self.known_hosts, "w") as f:
            f.write("[127.0.0.1]:%d %s\n" % (self.port, key_line(self.host_public)))

    def start(self, cmd):
        self.log_path = os.path.join(self.dir, self.name + ".log")
        self.out = open(self.log_path, "wb")
        self.process = subprocess.Popen(cmd, stdout=self.out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        wait_port(self.port, self.process, self.log)
        self.write_known_hosts()
        return self

    def __exit__(self, *exc):
        if self.process and self.process.poll() is None:
            self.process.kill()
        if self.process:
            self.process.wait()
            self.out.close()
        if self.own_dir:
            shutil.rmtree(self.dir, ignore_errors=True)


def can_unshare():
    """Can this process make a mount namespace of its own? Root can, unless a container took the capability away."""
    if os.geteuid() != 0 or not shutil.which("unshare"):
        return False
    return subprocess.run(["unshare", "-m", "true"], capture_output=True).returncode == 0


class Dropbear(Base):
    """Dropbear's server: `curve25519-sha256`, ChaCha20-Poly1305 and AES-GCM in 2022.83, the hybrid too in 2025.89."""
    name = "dropbear"

    def __enter__(self):
        if not shutil.which("dropbear") or not shutil.which("dropbearkey"):
            raise Missing("dropbear")
        key = os.path.join(self.dir, "dropbear_ed25519")
        subprocess.run(["dropbearkey", "-t", "ed25519", "-f", key], check=True, capture_output=True)
        out = subprocess.run(["dropbearkey", "-y", "-f", key], check=True, capture_output=True).stdout.decode()
        import base64
        line = [l for l in out.splitlines() if l.startswith("ssh-ed25519 ")][0]
        self.host_public = base64.b64decode(line.split()[1])[19:51]
        # -F foreground, -E log to standard error, -s no passwords, -p the address.
        cmd = ["dropbear", "-F", "-E", "-s", "-r", key, "-p", "127.0.0.1:%d" % self.port, "-P", os.path.join(self.dir, "dropbear.pid")]
        if self.banner is not None:
            cmd += ["-b", self.write_file("banner", self.banner)]
        if self.logins and can_unshare():
            # A home of the test's, with the key in `.ssh/authorized_keys`, bound over root's in a mount namespace that
            # only this server and its sessions see.
            home = os.path.join(self.dir, "dropbear_home")
            os.makedirs(os.path.join(home, ".ssh"), exist_ok=True)
            shutil.copy(self.authorized(), os.path.join(home, ".ssh", "authorized_keys"))
            os.chmod(os.path.join(home, ".ssh"), 0o700)
            os.chmod(os.path.join(home, ".ssh", "authorized_keys"), 0o600)
            real = pwd.getpwuid(0).pw_dir
            script = 'mount --bind "$1" "$2" && shift 2 && exec "$@"'
            cmd = ["unshare", "-m", "--propagation", "private", "sh", "-c", script, "sh", home, real] + cmd
        else:
            self.logins = False
        return self.start(cmd)


class Python(Base):
    """asyncssh's or paramiko's server, run by `scripts/pyserver.py` in a process of its own. `rekey`: the server
    starts a re-key after that many bytes."""

    def __init__(self, workdir=None, kex=None, ciphers=None, user_public=None, banner=None, rekey=None, **slice7):
        Base.__init__(self, workdir, user_public, banner, **slice7)
        self.kex = kex
        self.ciphers = ciphers
        self.rekey = rekey

    def __enter__(self):
        try:
            __import__(self.module)
        except ImportError:
            raise Missing(self.module)
        key = os.path.join(self.dir, self.name + "_host_key")
        self.host_public = ed25519_key(key)
        cmd = [sys.executable, os.path.join(HERE, "pyserver.py"), self.module, str(self.port), key]
        cmd += ["--kex", self.kex or "", "--ciphers", self.ciphers or "", "--authorized", self.authorized()]
        if self.banner is not None:
            cmd += ["--banner", self.write_file("banner", self.banner)]
        if self.rekey:
            cmd += ["--rekey", str(self.rekey)]
        if self.host_cert:
            cmd += ["--host-cert", self.sign_host(key)]
        return self.start(cmd)


class Asyncssh(Python):
    name = "asyncssh"
    module = "asyncssh"


class Paramiko(Python):
    name = "paramiko"
    module = "paramiko"


class Openssh(Base):
    """OpenSSH's `sshd`, run as the user who runs the test, from a configuration of its own. Missing on a machine
    without `sshd` (where `openssh-server` is not installed). `rekey`: its `RekeyLimit`, in bytes."""
    name = "openssh"

    def __init__(self, workdir=None, kex=None, ciphers=None, user_public=None, banner=None, rekey=None, **slice7):
        Base.__init__(self, workdir, user_public, banner, **slice7)
        self.kex = kex
        self.ciphers = ciphers
        self.rekey = rekey

    def __enter__(self):
        sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
        if not sshd:
            raise Missing("sshd")
        key = os.path.join(self.dir, "ssh_host_ed25519_key")
        self.host_public = ed25519_key(key)
        config = os.path.join(self.dir, "sshd_config")
        lines = ["HostKey " + key, "ListenAddress 127.0.0.1", "Port %d" % self.port, "PidFile none", "UsePAM no",
                 "StrictModes no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
                 "AuthorizedKeysFile " + self.authorized(), "LogLevel DEBUG1"]
        if self.banner is not None:
            lines.append("Banner " + self.write_file("banner", self.banner))
        if self.kex:
            lines.append("KexAlgorithms " + self.kex)
        if self.ciphers:
            lines.append("Ciphers " + self.ciphers)
        if self.rekey:
            lines.append("RekeyLimit %d" % self.rekey)
        if self.host_cert:
            lines.append("HostCertificate " + self.sign_host(key))
        if self.trusted_ca:
            lines.append("TrustedUserCAKeys " + self.write_file("trusted_ca", (self.trusted_ca + "\n").encode()))
        with open(config, "w") as f:
            f.write("\n".join(lines) + "\n")
        # sshd wants its own path absolute and a privilege separation directory that exists.
        os.makedirs("/run/sshd", exist_ok=True) if os.geteuid() == 0 else None
        return self.start([sshd, "-D", "-e", "-f", config])


def every():
    """The servers' classes, in the order the tests run them."""
    return [Openssh, Dropbear, Asyncssh, Paramiko]
