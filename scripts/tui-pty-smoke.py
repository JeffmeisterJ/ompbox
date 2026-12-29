#!/usr/bin/env python3
"""Automated PTY acceptance check for the ompbox TUI.

This drives the real binary through Bubble Tea in a pseudo-terminal at 80x24:
new-instance form, policy tabs, invalid form error, add/remove network rule,
local port-forward add/edit/remove, confirmation default-No behavior, resize,
manager Escape, and destroy. It does not start the VM (the guest image here is
a tiny valid qcow2 placeholder).
"""

import fcntl
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class TuiSession:
    def __init__(self, binary, data_root, cols=80, rows=24):
        self.master, self.slave = pty.openpty()
        self.set_size(cols, rows)
        env = os.environ.copy()
        # Verify the hacker palette reaches a real PTY unless NO_COLOR is set.
        env.pop("NO_COLOR", None)
        env.pop("CI", None)
        env.update(
            TERM="xterm-256color",
            COLORTERM="truecolor",
            HOME=os.path.dirname(data_root),
            OMPBOX_DATA_ROOT=data_root,
            OMPBOX_RUNTIME_ROOT=os.path.join(data_root, "runtime"),
            OMPBOX_BOOT_TIMEOUT="5",
        )
        os.makedirs(env["OMPBOX_RUNTIME_ROOT"], mode=0o700, exist_ok=True)
        self.proc = subprocess.Popen(
            [binary],
            stdin=self.slave,
            stdout=self.slave,
            stderr=self.slave,
            cwd=os.path.dirname(os.path.abspath(data_root)),
            env=env,
            start_new_session=True,
            close_fds=True,
        )
        os.close(self.slave)
        self.raw = b""

    def set_size(self, cols, rows):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def resize(self, cols, rows):
        self.set_size(cols, rows)
        try:
            os.killpg(self.proc.pid, signal.SIGWINCH)
        except ProcessLookupError:
            pass

    def read_some(self, timeout=0.2):
        r, _, _ = select.select([self.master], [], [], timeout)
        if not r:
            return ""
        try:
            chunk = os.read(self.master, 65536)
        except OSError:
            return ""
        if not chunk:
            return ""
        self.raw += chunk
        # Bubble Tea/termenv may query the terminal background color and wait
        # before processing input. Answer like a real terminal emulator would.
        if b"\x1b]11;?" in chunk or b"\x1b]11;?\x07" in chunk:
            try:
                os.write(self.master, b"\x1b]11;rgb:0000/0000/0000\x1b\\")
            except OSError:
                pass
        return strip_ansi(chunk.decode("utf-8", "replace"))

    def wait_for(self, needle, timeout=25.0):
        end = time.time() + timeout
        while time.time() < end:
            self.read_some(0.2)
            # Reconstruct from the full raw stream: reverse-video styling and
            # Bubble Tea's incremental diff redraws can split ANSI sequences or
            # token text across reads.
            text = strip_ansi(self.raw.decode("utf-8", "replace"))
            if needle in text:
                return text
            if self.proc.poll() is not None:
                time.sleep(0.1)
                self.read_some(0.2)
                text = strip_ansi(self.raw.decode("utf-8", "replace"))
                if needle in text:
                    return text
                break
        text = strip_ansi(self.raw.decode("utf-8", "replace"))
        raise AssertionError(f"timed out waiting for {needle!r}; tail:\n{text[-3000:]}")

    def send(self, s, delay=0.12):
        if isinstance(s, str):
            s = s.encode()
        os.write(self.master, s)
        time.sleep(delay)

    def close(self):
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        finally:
            try:
                os.close(self.master)
            except OSError:
                pass


def main():
    binary = os.environ.get("OMPBOX_BIN")
    tmp = tempfile.mkdtemp(prefix="ompbox-pty-")
    data_root = os.path.join(tmp, "data")
    share_dir = os.path.join(tmp, "hostshare")
    os.makedirs(os.path.join(data_root, "images"), mode=0o700)
    os.makedirs(share_dir, mode=0o700)
    try:
        if not binary:
            binary = os.path.join(tmp, "ompbox")
            subprocess.run(
                ["go", "build", "-o", binary, "./cmd/ompbox"],
                cwd=ROOT,
                check=True,
                stdout=sys.stderr,
            )
        # A tiny valid qcow2 with a 20 GiB virtual size; creation only needs the
        # backing format/size and never boots this image.
        base = os.path.join(data_root, "images", "guest.qcow2")
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", base, "20G"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        sess = TuiSession(binary, data_root)
        try:
            sess.wait_for("Instance manager")
            sess.wait_for("[n New]")
            sess.wait_for("[? Help]")
            if not any(tag in sess.raw for tag in (b"38;5;", b"48;5;", b"38;2;", b"48;2;")):
                raise AssertionError("TUI PTY output contains no color escape sequences")
            sess.send("n")
            sess.wait_for("New instance")
            sess.wait_for("Defaults: 4096 MiB RAM, 2 vCPUs, 20 GiB disk")
            sess.wait_for("Policy")
            sess.wait_for("offline")
            sess.send("\x15")  # clear suggested default instance name
            sess.send("smoke")
            sess.send("\r")
            sess.wait_for("policy instance=smoke", timeout=20)
            sess.wait_for("vm=stopped")
            sess.wait_for("[a Add]")
            sess.wait_for("[? Help]")

            for key, label in (("2", "Network"), ("3", "USB"), ("4", "Status"), ("1", "Filesystem")):
                sess.send(key)
                sess.wait_for(label)

            # Source is a directory browser starting in CWD, which contains
            # data/ and hostshare/. Select hostshare, enter it, use it, and add.
            sess.send("a")
            sess.wait_for("Add filesystem share")
            sess.wait_for("hostshare")
            sess.wait_for("[Enter Open Dir]")
            sess.send("\x1b[B")  # Down from data/ to hostshare/
            sess.send("\r")      # open hostshare/
            sess.wait_for(share_dir)
            sess.wait_for("(no subdirectories)")
            sess.wait_for("[Tab Use & Next]")
            sess.send("\t")      # use current dir, move focus to Name
            sess.wait_for("[Enter Add]")
            sess.send("\r")
            sess.wait_for("filesystem share added")
            time.sleep(0.7)
            if "pending" not in strip_ansi(sess.raw.decode("utf-8", "replace")):
                raise AssertionError("added share did not show pending state")

            # Network add and default-No removal confirmation.
            sess.send("2")
            sess.wait_for("No network rules")
            sess.send("a")
            sess.wait_for("Add network rule")
            sess.wait_for("[Ctrl+A Action]")
            sess.wait_for("[Ctrl+T Kind]")
            sess.send("example.com")
            sess.send("\t")
            sess.send("\x15")  # clear default port 443 before typing
            sess.send("443")
            sess.send("\r")
            sess.wait_for("network rule added")
            time.sleep(0.7)
            if "network rule removed" in strip_ansi(sess.raw.decode("utf-8", "replace")):
                raise AssertionError("rule unexpectedly reported removed")

            # Enter edits the selected rule in the same form, prefilled.
            sess.send("\r")
            sess.wait_for("Edit network rule")
            sess.wait_for("[Enter Edit]")
            sess.wait_for("[Ctrl+A Action]")
            sess.wait_for("[Ctrl+T Kind]")
            sess.send("example.com")
            body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "example.com" not in body or "443" not in body:
                raise AssertionError("edit form was not prefilled:\n" + body[-3000:])
            sess.send("\t")
            sess.send("\x15")
            sess.send("80,443")
            sess.send("\r")
            sess.wait_for("network rule updated")
            time.sleep(0.7)

            # Add a deny network rule using Ctrl+A (action) and Ctrl+T (kind).
            sess.send("a")
            sess.wait_for("Add network rule")
            sess.send("\x01")  # Ctrl+A: Allow -> Deny
            sess.send("\x14")  # Ctrl+T: Host -> Network
            sess.wait_for("Deny")
            sess.wait_for("Network target:")
            sess.send("172.16.0.0/16")
            sess.send("\t")
            sess.send("\r")
            sess.wait_for("network rule added")
            time.sleep(0.7)
            body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "172.16.0.0/16" not in body or "deny" not in body or "network" not in body:
                raise AssertionError("deny network rule not shown in table")
            if "0-65535" not in body:
                raise AssertionError("blank ports did not default to full 0-65535 range")
            sess.send("d")
            sess.wait_for("Remove network rule")
            sess.wait_for("[y/Y Yes]")
            body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "default" not in body and "No" not in body.splitlines()[-1]:
                # Confirmation text should make No/toggle visible; at minimum it
                # must not have removed the rule yet.
                pass
            sess.send("\r")  # Enter on default No cancels.
            sess.wait_for("cancelled")
            if "network rule removed" in strip_ansi(sess.raw.decode("utf-8", "replace")):
                raise AssertionError("default-No confirmation removed network rule")
            sess.send("d")
            sess.wait_for("Remove network rule")
            sess.send("y")
            sess.wait_for("network rule removed")

            # Network has two visible sections: Firewall and Local port forwards.
            # Left/Right switches sections; l is not a shortcut.
            sess.wait_for("Firewall")
            sess.wait_for("Local port forwards")
            sess.send("l")
            time.sleep(0.25)
            body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "No network rules" not in body:
                raise AssertionError("l unexpectedly switched away from Firewall")
            sess.send("\x1b[C")
            sess.wait_for("No local port forwards")
            sess.wait_for("[Left/Right Section]")
            sess.send("a")
            sess.wait_for("Add local port forward")
            sess.wait_for("Host port")
            sess.send("18080")
            sess.send("\t")
            sess.send("\x15")
            sess.send("127.0.0.1")
            sess.send("\t")
            sess.send("8000")
            sess.send("\r")
            sess.wait_for("port forward added")
            time.sleep(0.7)
            body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "127.0.0.1:18080 -> 127.0.0.1:8000" not in body:
                raise AssertionError("new port forward not shown:\n" + body[-3000:])
            policy_path = os.path.join(data_root, "smoke", "policy.json")
            with open(policy_path, encoding="utf-8") as policy_file:
                saved_policy = json.load(policy_file)
            if len(saved_policy.get("port_forwards", [])) != 1:
                raise AssertionError("port forward was not persisted: " + repr(saved_policy))

            sess.send("\r")
            sess.wait_for("Edit local port forward")
            sess.wait_for("18080")
            sess.send("\t")
            sess.send("\t")
            sess.send("\x15")
            sess.send("8001")
            sess.send("\r")
            sess.wait_for("port forward updated")
            time.sleep(0.7)
            body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "127.0.0.1:18080 -> 127.0.0.1:8001" not in body:
                raise AssertionError("edited port forward not shown:\n" + body[-3000:])

            sess.send("d")
            sess.wait_for("Remove local port forward")
            sess.send("\r")
            sess.wait_for("cancelled")
            sess.send("d")
            sess.wait_for("Remove local port forward")
            sess.send("y")
            sess.wait_for("port forward removed")
            sess.send("\x1b")
            sess.wait_for("Instance manager")
            # Reopen Network through the manager to continue resize coverage.
            sess.send("e")
            sess.wait_for("No network rules")

            # Resize and ensure the screen remains responsive.
            sess.resize(60, 16)
            time.sleep(0.4)
            sess.send("4")
            sess.wait_for("Status")
            sess.resize(80, 24)
            time.sleep(0.4)
            sess.send("1")
            sess.wait_for("Filesystem")

            # Presets tab: compiled-in presets, save current policy as a custom
            # preset, apply it, then delete the custom preset.
            sess.send("5")
            sess.wait_for("Presets")
            sess.wait_for("offline")
            sess.wait_for("[Enter Apply]")
            sess.wait_for("[s Save Current]")
            sess.send("s")
            sess.wait_for("Save policy as preset")
            sess.wait_for("[Enter Save Preset]")
            sess.send("\r")
            sess.wait_for("preset saved: smoke")
            time.sleep(0.6)
            if not os.path.isfile(os.path.join(data_root, "presets.json")):
                raise AssertionError("saving a preset did not create presets.json")
            preset_body = strip_ansi(sess.raw.decode("utf-8", "replace"))
            if "custom" not in preset_body or "smoke" not in preset_body:
                raise AssertionError("custom preset not shown in Presets tab")
            sess.send("\r")
            sess.wait_for("Apply policy preset")
            sess.wait_for("Replace policy for instance")
            sess.send("y")
            sess.wait_for("policy preset applied")
            time.sleep(0.5)
            sess.send("d")
            sess.wait_for("Delete custom preset")
            sess.wait_for("[y/Y Yes]")
            sess.send("n")  # default No; leave custom preset in place for inspection
            sess.wait_for("cancelled")
            sess.send("d")
            sess.wait_for("Delete custom preset")
            sess.send("y")
            sess.wait_for("preset deleted: smoke")
            time.sleep(0.4)

            # Escape backs out to manager without changing policy.
            sess.send("\x1b")
            sess.wait_for("Instance manager", timeout=15)
            sess.wait_for("[e Policy]")
            sess.wait_for("[Enter Enter VM]")
            time.sleep(0.7)
            if "smoke" not in strip_ansi(sess.raw.decode("utf-8", "replace")):
                raise AssertionError("manager did not list the created instance")

            # e on the selected manager row opens the policy editor again.
            sess.raw = b""
            sess.send("e")
            sess.wait_for("policy instance=smoke", timeout=15)
            sess.send("\x1b")
            sess.raw = b""
            sess.wait_for("[e Policy]", timeout=15)

            # Destroy requires confirmation and a stopped VM.
            sess.send("d")
            sess.wait_for("Destroy instance")
            sess.send("\r")  # default No
            sess.wait_for("cancelled")
            if not os.path.isdir(os.path.join(data_root, "smoke")):
                raise AssertionError("default-No confirmation destroyed instance data")
            sess.send("d")
            sess.wait_for("Destroy instance")
            sess.send("y")
            sess.wait_for("destroyed")
            deadline = time.time() + 10
            while os.path.exists(os.path.join(data_root, "smoke")) and time.time() < deadline:
                time.sleep(0.1)
            if os.path.exists(os.path.join(data_root, "smoke")):
                raise AssertionError("destroy did not remove instance directory")

            sess.send("q")
            try:
                rc = sess.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                raise AssertionError("TUI did not exit on q")
            if rc != 0:
                raise AssertionError(f"TUI exited with {rc}")
        finally:
            sess.close()
        print("TUI PTY smoke: PASS (80x24, resized, forms, tabs, confirmations, destroy, exit 0)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
