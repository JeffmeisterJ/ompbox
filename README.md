# omp-sandbox

`omp-sandbox` runs one oh-my-pi (`omp`) instance inside one rootless QEMU/KVM VM
on Linux x86_64. The host sees only directories you explicitly export, USB
devices you explicitly authorize, and one host-side egress proxy/DNS gateway.
A host TUI displays and changes filesystem, network, and USB policy while the
VM keeps running; `omp` itself keeps its normal TUI through an SSH attach.

There is no host daemon, systemd unit, D-Bus dependency, root requirement, or
install step. Each instance has an on-demand per-user supervisor that exits
when no VM needs it.

## Requirements

Host:

- Linux x86_64 with KVM (`/dev/kvm` accessible to your user)
- QEMU (`qemu-system-x86_64`, `qemu-img`) with KVM and `virtiofsd`
- `virtiofsd` supporting `--sandbox=namespace` and `--readonly`
- OpenSSH client (`ssh`), `ssh-keygen`
- `mkisofs` (for the image build and per-instance seed ISOs)
- Go (for building the binary and guest image)
- An `omp` binary on `PATH`, or its path in `OMP_BIN`
- For USB pass-through, permission to open the host USB device node; see
  [Host USB access](#host-usb-access)

The guest image is Debian 13 (trixie) genericcloud amd64. Guest networking is
IPv4-only and only TCP is proxied; see [Security model and limitations](#security-model-and-limitations).

## Build the guest image

```sh
scripts/build-image.sh
```

The script verifies the published Debian `SHA512SUMS`, builds a static
`omp-sandbox` binary (`CGO_ENABLED=0`), copies `omp`, provisions a throwaway
build VM, installs the guest files, seals the image, and writes:

- `${OMP_SANDBOX_DATA_ROOT:-${XDG_DATA_HOME:-$HOME/.local/share}/omp-sandbox}/images/guest.qcow2`
- `.../images/manifest.json`

`manifest.json` records the image path/hash/size, base image URL and verified
SHA512, `omp` and sandbox SHA256 digests, creation time, and host tool
versions. A copy with the same schema is installed in the guest at
`/etc/omp-sandbox/manifest.json` (the final image digest is only known after
sealing, so the guest copy leaves the image digest empty and size zero).

The build installs Debian's generic `linux-image-amd64` and removes the cloud
kernel: the Debian cloud kernel ships with `CONFIG_USB_SUPPORT=n`, which would
make guest USB passthrough impossible. The generic kernel provides xHCI,
`usbhid`, USB serial, and USB-storage support; `virtiofs` and `xhci_pci` are
loaded at boot.

The build uses a temporary directory removed on exit. No build SSH key is
left in the image.

`python3 scripts/tui-pty-smoke.py` runs an automated 80x24 PTY smoke test of
the instance manager, forms, tabs, confirmations, resize handling, and destroy
flow against a temporary data root.

Environment overrides:

| Variable | Purpose |
| --- | --- |
| `OMP_SANDBOX_DATA_ROOT` | Absolute data root override |
| `OMP_BIN` | Path to the `omp` binary (default `command -v omp`) |
| `BASE_IMAGE_URL` | Debian genericcloud qcow2 URL |
| `SHA512SUMS_URL` | Matching `SHA512SUMS` URL |
| `BASE_IMAGE_SHA512` | Expected base SHA512 (skips `SHA512SUMS` lookup) |
| `BASE_IMAGE_FILE` | Use a local base qcow2 instead of downloading |
| `OMP_SANDBOX_CACHE_DIR` | Cache directory for downloaded base images |
| `BUILD_MEMORY_MIB` / `BUILD_VCPUS` / `BUILD_DISK_GIB` | Build VM sizing |

The build uses a temporary directory removed on exit. No build SSH key is
left in the image.

## Doctor

```sh
omp-sandbox doctor
```

Checks the host prerequisites (KVM, QEMU, `virtiofsd` capabilities, `mkisofs`,
OpenSSH) and the guest image/manifest.

## Host TUI

Run with no arguments:

```sh
omp-sandbox
```

The interface uses a framed, ncurses-style full-screen layout: bordered title
and content panels, a reverse-video tab/selection marker, status/error lines,
and a persistent button bar at the bottom above the frame border. Enabled
actions are shown as `[key Label]`; unavailable actions remain visible as
`(key Label)`. The action bar wraps to fit narrow terminals and is reserved
before body content, so it stays visible even with active errors and compact
terminals (the PTY smoke test covers 40x12 and 80x24). Keyboard shortcuts and
the visible buttons are the same commands.

The theme uses a matrix-green double-line frame, cyan title/tab accents, amber
status text, red errors, neon selected rows/button pills, and a few terminal
icons (🖥/🛰 title, 📁/🌐/🔌/📊 tabs). `NO_COLOR=1` disables ANSI colors while
keeping all text markers and button brackets; color output works even when a
CI environment variable is present in an interactive PTY.

The instance manager lists instances from the data root with name, VM state,
policy generation, share/rule/USB counts, and error count.

Manager keys:

| Key | Action |
| --- | --- |
| `Enter` | Open the selected instance's policy screen |
| `o` | Start the instance if needed and attach `omp`; `Ctrl-D` detaches back to the TUI while `omp` keeps running, and a later attach resumes it |
| `n` | New-instance form: name (prefilled with the next free `sandbox`, `sandbox-2`, ... name), memory MiB (default 4096), vCPUs (default 2), disk GiB (default 20). Validates the name and built guest image, creates the instance and opens its supervisor without starting the VM |
| `s` | Start or stop the VM (stop requires confirmation) |
| `d` | Destroy a stopped instance after confirmation; deletes instance state, never host share directories |
| `r` | Refresh the instance list |
| `?` | Key help |
| `q` / `Ctrl+C` | Quit the TUI, leaving any VM and supervisor running |

### Policy screen

Tabs: `1` Filesystem, `2` Network, `3` USB, `4` Status; `Tab`/`Shift-Tab`
cycles. The header shows instance name, VM state, generation, and error count.
`?` shows key help, `q`/`Ctrl+C` exits the whole TUI without stopping the VM,
and `Escape` backs out of a manager-originated policy screen without changing
policy (when no request is in flight). `r` refreshes the snapshot.

Confirmations start at **No** and are never preselected: `y`/`Y` confirms,
`n`/`N`/`Escape` cancels, `Left`/`Right`/`Tab`/`Shift-Tab` or `Space` toggles
the choice, and `Enter` applies the selected choice.

Every action calls the supervisor immediately. Conflicting controls are
disabled only while a request is outstanding; other tabs stay navigable. After
the supervisor answers, the snapshot is refreshed and the actual state or
error is shown in a persistent status line (not a transient toast). Rendering
does not rely on color alone and works at 80x24 with keyboard only.

**Filesystem**

- Rows: name, mode, host source, `/mnt/omp/<name>`, actual state
  (`mounted`, `pending`, `revoking`, or `failed` with error).
- `a`: add form. Source path (absolute directory; `Tab` completes directories
  from the host filesystem and moves fields), share name prefilled from the
  source basename and editable, mode default `ro` toggled to `rw` with `Ctrl+T`
  (or `Space`/`Left`/`Right` on the mode field). Source has no implicitly
  shared path; placeholder text shows an example. `Enter` submits, `Escape`
  cancels. Rejects missing/non-directory paths and duplicate names before
  sending anything.
- `m`: toggle the selected share's mode after confirming that guest processes
  holding it may be killed.
- `d`: remove the selected share after a confirmation naming the path and
  explaining that guest processes holding it may be killed.

**Network**

- Rows: kind (host/CIDR), target, ports, active-flow count, and state/error.
- `a`: add form with Hostname/CIDR selector (`Ctrl+T`, or `Space`/`Left`/`Right`
  on the selector), target placeholder, and ports prefilled with the safe
  default `443` (comma- or space-separated; `Ctrl+U` clears a field). Host
  entries accept an exact name or `*.suffix` (matching subdomains, not the
  suffix apex). `Enter` submits, `Escape` cancels. Submit validates and adds the
  rule immediately. Duplicate canonical additions are a visible no-op.
- `d`: remove the selected rule after confirmation; removal closes active
  flows that only that rule allowed.

**USB**

- Live table refreshes every second while visible, on `r`, and after every
  action. It lists every non-hub host USB device plus authorized rules whose
  device is absent. `Up`/`Down` (or `j`/`k`) selects rows.
- Columns: bus-port, vendor:product, serial (or `-`), product/manufacturer,
  class flags (HID/input, storage), authorization, and actual state
  (`not allowed`, `allowed`, `attached`, `error`, or `allowed, absent`).
- `Space` toggles the selected row:
  - Present unauthorized device: creates one exact rule from vendor, product,
    and serial when a serial exists, otherwise vendor, product, and that port.
  - HID/input (interface class 03 or boot keyboard/mouse) or mounted storage:
    requires a separate confirmation naming the risk that the host may lose
    that device. The confirmation is never preselected.
  - Allowed present device: revokes every rule matching it and detaches it
    immediately.
  - Absent authorized rule: removes that rule.
- A row whose attach failed stays visible with its error.

**Status**

Shows supervisor PID, QEMU PID, VM uptime, generation, paths, per-item
actual/pending errors, and the last 100 supervisor events. `Up`/`Down`/`PgUp`/`PgDn`
scroll the event list.

- `s`: start or stop the VM (stop requires confirmation). Starting applies the
  saved policy and waits for readiness. Stopping performs a graceful shutdown
  with a forced timeout.
- `o`: attach `omp`. Press `Ctrl-D` inside the attached terminal to detach
  back to the TUI without exiting `omp`; attaching again reconnects to the same
  running session.

While the VM is stopped, policy edits update and persist desired state only and
show as pending until start.

## CLI forms

```sh
omp-sandbox policy NAME
omp-sandbox attach NAME [--workspace SHARE]
omp-sandbox exec NAME -- COMMAND...
```

- `policy NAME` opens that instance's policy screen directly.
- `attach NAME` starts the VM if needed and attaches `omp` over SSH. The SSH
  connection uses the per-instance key, known-hosts file, and a `ProxyCommand`
  over the Unix-socket hostfwd; there is no host TCP listener. `omp` runs as
  guest user `omp` in `/mnt/omp/<workspace>` when named, or when exactly one
  share exists, otherwise in `$HOME`. A missing workspace fails before SSH.
  Inside the guest, `omp` runs in a persistent PTY session owned by a small
  session broker. `Ctrl-D` is intercepted by the guest client and closes only
  the attach connection: it returns to the TUI (or shell) without sending EOF
  to `omp`, leaving the running `omp` session untouched for the next attach.
  Quitting `omp` itself ends the session and propagates its exit status.
  The session broker is part of the sealed guest image; rebuild the image and
  recreate instances created from older images to get this behavior.
- `exec NAME -- COMMAND...` uses the same path without a PTY and propagates the
  command's exit code.

## Lifecycle, data paths, and supervisor

Data root:

1. `OMP_SANDBOX_DATA_ROOT` (if absolute)
2. `$XDG_DATA_HOME/omp-sandbox` (if `XDG_DATA_HOME` is absolute)
3. `~/.local/share/omp-sandbox`

Each instance directory contains immutable `instance.json`, durable
`policy.json`, the qcow2 overlay, the per-instance SSH key, known-hosts file,
and seed ISO. Built images live under `images/` with `guest.qcow2` and
`manifest.json`. Data and runtime directories are mode 0700; sockets are mode
0600.

Runtime root fallback order:

1. `OMP_SANDBOX_RUNTIME_ROOT` (if absolute)
2. `$XDG_RUNTIME_DIR/omp-sandbox`
3. `/run/user/<uid>/omp-sandbox` (if writable)
4. `$TMPDIR/omp-sandbox-<uid>`

Supervisor behavior:

- A client connects to the instance control socket. If no supervisor is
  running, it acquires the per-instance `flock`, spawns
  `omp-sandbox __supervise NAME` in a new session detached from the terminal,
  and waits for the socket. Only the lock holder removes a stale socket.
- A running VM keeps the supervisor alive with no clients connected.
- When the VM is stopped and the last control connection closes, the supervisor
  exits. A TUI holds a persistent connection, so stopping a VM from the TUI
  keeps policy and USB listings available until the TUI exits.
- Quitting the TUI or closing its terminal leaves a running VM and supervisor
  alive. Host reboot loses no durable policy or VM disk but starts nothing
  automatically; the next client respawns the supervisor.
- QEMU and every helper child receive a parent-death SIGKILL: if the supervisor
  dies, the VM and host backends die rather than run without policy management.
- `destroy` is refused unless the VM is stopped and the action is confirmed.

## Host USB access

USB authorization never elevates privileges. The supervisor attempts to open
the host device node as the invoking user; on `EACCES` it reports the device
path and supervisor user.

If your session does not already grant access to USB device nodes, an
administrator can install the sample udev rule in
`scripts/80-omp-sandbox-host-usb.rules`. It is **never installed
automatically**. Replace `@USER@` with your login name:

```sh
sed "s/@USER@/$(id -un)/g" scripts/80-omp-sandbox-host-usb.rules \
  | sudo tee /etc/udev/rules.d/80-omp-sandbox-host-usb.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=usb --action=add
sudo udevadm trigger --subsystem-match=tty --action=add
```

Re-plug the device if it was already attached.

## Security model and limitations

- **Host isolation:** each instance is a QEMU/KVM VM with `q35`, KVM, one
  `virtio-net-pci`, one overlay disk, `qemu-xhci` USB controllers, and
  virtio-serial for QGA. No host GPU, audio, or other host devices are attached
  except authorized USB devices.
- **Filesystem:** only explicitly granted directories are exported, each via
  its own `virtiofsd` with `--sandbox=namespace` and `--cache=auto`;
  read-only grants use `--readonly`, enforced by the host including against
  guest root. The guest path is always `/mnt/omp/<name>`. Removing or
  downgrading a grant revokes guest access first, killing guest processes
  holding the path if necessary; read-write access is bounded by your host
  user's own permissions on the source tree.
- **Network:** QEMU user networking uses `restrict=on` as the default-deny host
  boundary. Only two `guestfwd` endpoints exist: the supervisor's HTTP proxy
  (10.0.2.100:3128) and DNS-over-TCP gateway (10.0.2.100:5353). Host rules are
  matched against destination hostname/CIDR and port; hostname targets resolve
  only to globally routable addresses unless an explicit CIDR rule covers the
  resolved address and port. No TLS termination or certificate installation is
  performed. DNS allows only A queries for names covered by hostname rules
  (TTL capped at 60 s); CIDR rules need no DNS.
- **Only TCP is proxied:** non-loopback UDP and ICMP are denied; an allowed UDP
  service is not supported by the policy model.
- **IPv4-only guest:** `ipv6.disable=1` is on the guest kernel command line;
  DNS returns empty answers for AAAA.
- **Guest plumbing:** `netproxy` runs as the unprivileged system user
  `netproxy` with only `CAP_NET_BIND_SERVICE` and `CAP_NET_ADMIN`. A root mount
  helper invoked by the host over QGA performs mount/revoke operations; QGA and
  QMP are host-only Unix sockets. The guest nftables rules are for transparency
  and do not replace host-side enforcement. Static `/etc/resolv.conf` points to
  `127.0.0.1`; DHCP-provided DNS is disabled.
- **USB:** only devices matching current rules are attached; ambiguous matches
  attach neither and are reported. Up to 8 devices are passed concurrently.
  HID/input and mounted-storage authorization requires an explicit risk
  confirmation. Physical attach failures are reported as item errors.
- **Host support:** Linux x86_64 only. KVM, QEMU, `virtiofsd`, and an OpenSSH
  client are required; missing KVM or lack of `vhost-user-fs-pci` hotplug is a
  hard failure rather than a software-emulation fallback.
- **No automatic start:** VMs do not auto-start at host boot. Guest disk state
  (including `omp` login) persists across stop/start.
