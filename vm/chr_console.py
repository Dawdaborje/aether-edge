#!/usr/bin/env python3
"""Boot the CHR qcow2 overlay under QEMU/KVM and drive the RouterOS serial console with pexpect.
Smoke mode (default): boot, log in, clear first-boot prompts, print identity + resource, quit.
Usage: chr_console.py [--net <qemu-net-args...>]  (default net = user mode, for the smoke test)
The real lab passes tap NIC args and a longer command list via import_config()."""
import os, sys, time, pexpect

HERE = os.path.dirname(os.path.abspath(__file__))
DISK = os.path.join(HERE, "disk.qcow2")
NEWPW = "labpass-123"  # smoke test sets a known admin password so we can SSH later

net = sys.argv[sys.argv.index("--net") + 1:] if "--net" in sys.argv else ["-nic", "user"]
qemu = ["qemu-system-x86_64", "-enable-kvm", "-m", "256", "-smp", "1",
        "-drive", f"file={DISK},format=qcow2,if=virtio", "-display", "none", "-nographic", *net]
print("QEMU:", " ".join(qemu), flush=True)

child = pexpect.spawn(qemu[0], qemu[1:], timeout=120, encoding="utf-8", codec_errors="replace")
child.logfile_read = sys.stdout

try:
    # CHR boots to a login prompt. Default creds: admin / (empty).
    child.expect(r"MikroTik Login:|Login:", timeout=120)
    child.sendline("admin")
    child.expect(r"[Pp]assword:")
    child.sendline("")  # empty default password
    # First login: license question and/or forced password change, in some order. Handle a few.
    for _ in range(6):
        i = child.expect([r"software license\?.*\]:",          # 0 license Y/n
                          r"[Nn]ew password",                    # 1 set new password
                          r"[Rr]epeat new password",             # 2 repeat
                          r"current password",                   # 3 (unlikely w/ empty)
                          r"\[admin@[^\]]*\]\s*>",              # 4 reached prompt
                          pexpect.TIMEOUT], timeout=30)
        if i == 0:   child.sendline("n")
        elif i == 1: child.sendline(NEWPW)
        elif i == 2: child.sendline(NEWPW)
        elif i == 3: child.sendline("")
        elif i == 4: break
        else: break
    # We are at the prompt (or close). Run a couple of harmless queries.
    child.sendline("/system identity print")
    child.expect(r"\[admin@[^\]]*\]\s*>", timeout=20)
    child.sendline("/system resource print")
    child.expect(r"\[admin@[^\]]*\]\s*>", timeout=20)
    child.sendline("/system routerboard print")
    child.expect(r"\[admin@[^\]]*\]\s*>", timeout=20)
    print("\n\n=== SMOKE OK: reached RouterOS prompt and ran commands ===", flush=True)
finally:
    try:
        child.sendcontrol("a"); child.send("x")  # qemu quit via monitor (ctrl-a x)
    except Exception:
        pass
    time.sleep(1)
    if child.isalive():
        child.terminate(force=True)
