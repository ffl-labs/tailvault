#!/usr/bin/env python3
"""Expose a swtpm unix socket as a TPM2 *character device* (a pty slave).

Emulation only. The build host (an LXC container) has no tpm_vtpm_proxy/cuse kernel
modules, so /dev/tpmrm0 cannot exist. keyd's go-tpm transport needs a char device that
takes one raw TPM2 command per write and returns one response per read, which a raw-mode
pty slave does. A real node B (Proxmox VM + vTPM) has /dev/tpmrm0 and does not use this.

usage: vtpm-bridge.py <swtpm-data-socket> <symlink> <owner-user>
"""
import os, pty, pwd, signal, socket, struct, sys, tty

sock_path, link, owner = sys.argv[1:4]
pw = pwd.getpwnam(owner)
master, slave = pty.openpty()
tty.setraw(slave)               # no echo / line editing / CR translation
name = os.ttyname(slave)
os.chown(name, pw.pw_uid, pw.pw_gid)
os.chmod(name, 0o600)
tmp = link + ".new"
try:
    os.unlink(tmp)
except FileNotFoundError:
    pass
os.symlink(name, tmp)
os.replace(tmp, link)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
print(f"vtpm-bridge: {link} -> {name} -> {sock_path}", flush=True)


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError("swtpm closed")
        b += c
    return b


while True:
    cmd = os.read(master, 8192)   # this process keeps a slave fd open, so no EIO between clients
    if len(cmd) < 10:
        continue
    want = struct.unpack(">I", cmd[2:6])[0]
    while len(cmd) < want:
        cmd += os.read(master, 8192)
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(sock_path)
        s.sendall(cmd[:want])
        hdr = recv_exact(s, 10)
        size = struct.unpack(">I", hdr[2:6])[0]
        rsp = hdr + recv_exact(s, size - 10)
    os.write(master, rsp)
