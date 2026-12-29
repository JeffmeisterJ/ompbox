# ompbox

`ompbox` runs one oh-my-pi (`omp`) instance inside one rootless QEMU/KVM VM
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

## Build the host binary

Requires Go 1.24 or newer. From the repository root:

```sh
go build -o ompbox ./cmd/ompbox
```

This produces the `./ompbox` host/guest binary. For a static build:

```sh
CGO_ENABLED=0 go build -o ompbox ./cmd/ompbox
```

Run it from the repository with `./ompbox`, or install it on your `PATH`:

```sh
install -d "$HOME/.local/bin"
install -m 0755 ompbox "$HOME/.local/bin/ompbox"
```

`scripts/build-image.sh` builds its own static `ompbox` binary for the guest,
so build the host binary separately when you want to run the CLI or TUI.

## Build the guest image

```sh
scripts/build-image.sh [--omp-config PATH] [--models-config PATH]
```

`--omp-config PATH` copies a host OMP `config.yml` file into the image at
`/etc/ompbox/omp-config.yml`. `--models-config PATH` (alias
`--omp-models-config`) copies an OMP `models.yml` provider/model file into the
image at `/etc/ompbox/omp-models.yml`. Each new sandbox installs them as
`/home/omp/.omp/agent/config.yml` and `/home/omp/.omp/agent/models.yml` on
first boot unless a saved OMP profile is selected in the TUI. The sandbox's
copies remain writable by `omp` and changes are isolated to that sandbox's
overlay disk.

The script verifies the published Debian `SHA512SUMS`, builds a static
`ompbox` binary (`CGO_ENABLED=0`), copies `omp`, provisions a throwaway
build VM, installs the guest files, seals the image, and writes:

- `${OMPBOX_DATA_ROOT:-${XDG_DATA_HOME:-$HOME/.local/share}/ompbox}/images/guest.qcow2`
- `.../images/manifest.json`

`manifest.json` records the image path/hash/size, base image URL and verified
SHA512, `omp` and sandbox SHA256 digests, creation time, and host tool
versions. A copy with the same schema is installed in the guest at
`/etc/ompbox/manifest.json` (the final image digest is only known after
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
| `OMPBOX_DATA_ROOT` | Absolute data root override |
| `OMP_BIN` | Path to the `omp` binary (default `command -v omp`) |
| `BASE_IMAGE_URL` | Debian genericcloud qcow2 URL |
| `SHA512SUMS_URL` | Matching `SHA512SUMS` URL |
| `BASE_IMAGE_SHA512` | Expected base SHA512 (skips `SHA512SUMS` lookup) |
| `BASE_IMAGE_FILE` | Use a local base qcow2 instead of downloading |
| `OMPBOX_CACHE_DIR` | Cache directory for downloaded base images |
| `BUILD_MEMORY_MIB` / `BUILD_VCPUS` / `BUILD_DISK_GIB` | Build VM sizing |

The build uses a temporary directory removed on exit. No build SSH key is
left in the image.

## Doctor

```sh
ompbox doctor
```

Checks the host prerequisites (KVM, QEMU, `virtiofsd` capabilities, `mkisofs`,
OpenSSH) and the guest image/manifest.

## Host TUI

Run with no arguments:

```sh
ompbox
```

The interface uses a framed, ncurses-style full-screen layout: bordered title
and content panels, a reverse-video tab/selection marker, status/error lines,
and a persistent button bar at the bottom above the frame border. Enabled
actions are shown as `[key Label]`; unavailable actions remain visible as
`(key Label)`. The action bar wraps to fit narrow terminals and is reserved
before body content, so it stays visible even with active errors and compact
terminals (the PTY smoke test covers 40x12 and 80x24). Keyboard shortcuts and
the visible buttons are the same commands.

The theme uses a soft Catppuccin-inspired lipgloss palette: rounded muted
borders, a pink brand accent, colored Nerd Font glyphs for title and tabs
(desktop, sliders, folder, globe, plug, chart), surface-backed table headers,
mauve selected rows, pink active-tab pills, and surface buttons with pink
keycaps. Icons require a terminal font patched with Nerd Fonts; and their color
comes from the ANSI foreground style. `NO_COLOR=1` disables ANSI colors while
keeping all text markers and button brackets; color output works even when a CI
environment variable is present in an interactive PTY.

The instance manager lists instances from the data root with name, VM state,
policy generation, share/rule/USB counts, and error count.

Manager keys:

| Key | Action |
| --- | --- |
| `Enter` | Enter the selected VM: start it if needed and attach `omp`; `Ctrl-D` detaches back to the TUI while `omp` keeps running, and a later Enter/attach resumes it |
| `e` | Open the selected instance's policy screen; changes apply live if the VM is running |
| `n` | New-instance form: name (prefilled with the next free `sandbox`, `sandbox-2`, ... name), memory MiB (default 4096), vCPUs (default 2), disk GiB (default 20), **Policy** preset (default `offline`), and **OMP Config** profile (default `(image default)`). `Tab` to a field and use `Left`/`Right` to cycle Policy or OMP Config. Validates the name, selected preset, selected OMP profile, and built guest image, creates the instance and opens its supervisor without starting the VM |
| `s` | Start or stop the VM (stop requires confirmation) |
| `d` | Destroy a stopped instance after confirmation; deletes instance state, never host share directories |
| `c` | Save the selected running sandbox's current OMP config as a TUI profile |
| `p` | Open OMP profiles: export or delete saved configs |
| `x` | Open the manifest export: pick an OMP profile and a custom preset, choose a path, and write a [sandbox manifest](#sandbox-manifest) YAML for `ompbox import` |
| `r` | Refresh the instance list |
| `?` | Key help |
| `q` / `Ctrl+C` | Quit the TUI, leaving any VM and supervisor running |

### OMP config profiles

A new sandbox starts with the image default OMP settings (`config.yml` and,
when supplied, `models.yml`) or the OMP profile chosen in the new-instance
form. The files are installed at `/home/omp/.omp/agent/config.yml` and
`/home/omp/.omp/agent/models.yml` on first boot, owned by the sandbox's `omp`
user, and persist in the sandbox overlay. Inside the sandbox, `omp` and its
tools can edit them normally without affecting any other sandbox.

Profiles are managed from the instance manager and stored in
`DATA_ROOT/omp-profiles.json` (mode 0600). Each profile stores a name, optional
description, `config.yml` text, optional `models.yml` provider/model text,
source sandbox name, and creation time.

- Select a running sandbox in the manager and press `c` to read its current
  `config.yml` and `models.yml` through the guest agent and save them as one
  profile. The form asks for a profile name (`[a-z0-9][a-z0-9_-]{0,31}`) and
  optional description; duplicate names are rejected inline.
- Press `p` to open the **OMP profiles** screen. `Up`/`Down` selects a profile;
  `e` exports `config.yml` to the config path and, when present, `models.yml`
  to a second models path (`Tab` switches between the path fields; relative
  paths resolve from the current directory and `~` is expanded), `d` deletes
  the profile after confirmation, and `r` reloads `omp-profiles.json`.
- When creating a new sandbox, select a saved profile on the **OMP Config**
  field with `Left`/`Right`. The selected profile's `config.yml` and
  `models.yml` are copied into the new sandbox on first boot; later edits
  inside that sandbox stay local.

### Policy screen

Tabs: `1` Filesystem, `2` Network, `3` USB, `4` Status, `5` Presets;
`Tab`/`Shift-Tab` cycles. The header shows instance name, VM state, generation,
and error count.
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
- `a`: add form with a host directory browser for Source instead of a text
  field. The browser starts in the current working directory of
  `ompbox` when no share path has been added yet in this UI session, and
  otherwise starts in the last added share directory (or the last existing
  share's source when reopening the screen). It lists directories only and
  treats the current directory as the selected source. `Up`/`Down` (or
  `j`/`k`) selects a subdirectory, `Enter`/`Right` opens it,
  `Backspace`/`Left` goes to the parent (restoring the previous selection),
  `.` toggles hidden directories, and `r` refreshes. `c` selects the special
  filesystem source `cwd` (press `c` again to return to the browsed directory);
  `cwd` resolves to the working directory where the `ompbox` supervisor
  was started, so the same policy follows the directory from which it is
  started. `Tab` uses the selected source and moves to Name; the name is
  generated from the directory basename and remains editable, and the mode
  defaults to `ro` (`Ctrl+T` or `Space`/`Left`/`Right` toggles to `rw`).
  `Enter` on Name or Mode submits and `Escape` cancels. The browser only offers
  existing directories, but submit still rejects a directory removed after
  browsing, missing/non-directory targets, and duplicate names before sending
  anything. Ordinary share sources remain absolute host paths.
- `m`: toggle the selected share's mode after confirming that guest processes
  holding it may be killed.
- `d`: remove the selected share after a confirmation naming the path and
  explaining that guest processes holding it may be killed.

**Network**

The tab has two visible sections: **Firewall** for outbound rules and **Local
port forwards** for host-to-guest TCP mappings. Use `Left`/`Right` to switch
sections; `Tab`/`Shift+Tab` still switch the five main tabs. `Escape` exits
the policy editor directly to the manager from either section.

- **Firewall** rows: action (`allow`/`deny`), kind (`host`/`network`), target, ports,
  active-flow count, and state/error.
- `Enter`: edit the selected rule in the same form, prefilled with its action,
  kind, target, and ports; `Enter` submits the update and `Escape` cancels.
- `a`: add form with:
  - **Action**: `Allow` (default) or `Deny`; `Ctrl+A`, or `Space`/`Left`/`Right`
    on the Action field toggles it.
  - **Kind**: `Host` (default) or `Network`; `Ctrl+T`, or
    `Space`/`Left`/`Right` on the Kind field toggles it.
  - **Target**:
    - Host accepts an exact hostname, `*.suffix` wildcard (subdomains only, not
      the suffix apex), or an exact IPv4 address such as `172.16.44.107`.
    - Network accepts an IPv4 CIDR prefix such as `0.0.0.0/0`,
      `172.16.0.0/16`, or `10.0.0.0/8`. A `/32` is canonicalized as a Host
      rule because it identifies a single host.
  - **Ports**: blank by default, which means the full range `0-65535`.
    Comma- or space-separated single ports and inclusive ranges are accepted,
    for example `443`, `80,443`, `8000-9000`, or `0,80,8000-9000`. `Ctrl+U`
    clears a field. Port ranges are stored compactly as `port_ranges` and
    displayed as `8000-9000`; overlapping or adjacent ranges canonicalize
    together.
  - `Enter` submits and `Escape` cancels. Submit validates and adds the rule
    immediately. Duplicate canonical action/target/ports additions are a
    visible no-op; an allow and deny pair for the same target/ports can coexist.
- **Precedence** (highest first):
  1. Matching **deny host** rule.
  2. Matching **allow host** rule.
  3. Matching **deny network** rule.
  4. Matching **allow network** rule.
  5. Default deny.
  Thus host rules override all network rules (an exact host allow inside a
  denied subnet is allowed), and within a layer deny overrides allow (network
  `0.0.0.0/0` allow plus `172.16.0.0/16` deny allows everything except that
  subnet). CIDR matching is literal: `172.16.0.0/16` does not include
  `172.17.0.0/16`; use `172.16.0.0/12` to cover both.
- `d`: remove the selected rule after confirmation; removal closes active
  flows no longer allowed by the current policy.
- **Local port forwards** maps a host loopback port to a guest TCP endpoint, for example
  `127.0.0.1:18080 -> 127.0.0.1:8000` for a local MCP server. Press `a` to add,
  `Enter` to edit, and `d` to remove after confirmation. The host port must be
  unique; the guest address defaults to `127.0.0.1` and accepts IPv4 addresses.
  While the VM is running, listeners and active connections are reconciled
  live; stopping the VM closes them. Saved forwards are pending until start.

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

**Presets**

- Lists compiled-in presets first (`built-in`: `offline`, `web`,
  `web-public`, `dev`) followed by custom presets from
  `DATA_ROOT/presets.json` (`custom`). Each row shows filesystem, network, and
  USB rule counts; the selected preset's description is shown below the table.
- `Up`/`Down` selects a preset.
- `Enter` opens a default-No confirmation to replace the instance's entire
  desired policy with the selected preset. Applying is live when the VM is
  running: network policy updates first, removed or changed filesystem/USB
  grants are revoked, and new grants are applied. A preset whose filesystem
  share source no longer exists is rejected before persistence; the special
  `cwd` share source is portable and resolves to the supervisor's working
  directory when applied/started. Applying a preset equal to the current policy
  is a no-op.
- `s` saves the current instance policy (shares, network rules, USB rules) as
  a new custom preset. The form asks for a name (`[a-z0-9][a-z0-9_-]{0,31}`)
  and optional description, then writes `DATA_ROOT/presets.json` atomically.
  Built-in names and duplicate custom names are rejected inline.
- `d` deletes the selected custom preset after confirmation. Built-in presets
  cannot be deleted. Deleting a preset does not change existing instances.
- `r` reloads `presets.json`.

Built-in presets are compiled directly into the executable (no external files
are required to use them):

| Preset | Policy |
| --- | --- |
| `offline` | Default-deny; no filesystem, network, or USB grants |
| `web` | Allow `0.0.0.0/0` ports 80,443 |
| `web-public` | `web` plus network deny rules for `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `127.0.0.0/8` |
| `dev` | Allow `0.0.0.0/0` ports 22,80,443 |

Custom presets live with the rest of the durable configuration under
`DATA_ROOT` (`presets.json`). Built-in presets include no host paths; custom
presets saved from an instance keep its filesystem share paths and are
validated against the host when applied.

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
ompbox policy NAME
ompbox attach NAME [--workspace SHARE]
ompbox exec NAME -- COMMAND...
ompbox import [-f|--force] MANIFEST.yaml
```

- `policy NAME` opens that instance's policy screen directly.
- `import [-f|--force] MANIFEST.yaml` imports a sandbox definition in one file:
  it installs the policy as a custom preset in `presets.json` and saves the OMP
  config/models as a profile in `omp-profiles.json`. It does not build or modify
  the guest image. See [Sandbox manifest](#sandbox-manifest) for the schema.
  Existing presets/profiles with the same name are rejected unless `--force`
  overwrites them. Import never creates an instance: select the new preset and
  OMP profile when creating a sandbox in the TUI (`n`).
- `attach NAME` starts the VM if needed and attaches `omp` over SSH. The SSH
  connection uses the per-instance key, known-hosts file, and a `ProxyCommand`
  over a private Unix socket bridged to an ephemeral `127.0.0.1` QEMU hostfwd
  port (QEMU 8.2 cannot bind hostfwd directly to a Unix socket). `omp` runs as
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

### Sandbox manifest

```yaml
omp:
  name: ghidra                 # OMP profile name; [a-z0-9][a-z0-9_-]{0,31}
  config: |                    # config.yml content for the OMP profile
    model: qwen4-35b
  models: |                    # optional models.yml content
    providers:
      local:
        base_url: http://ghidra.holmes.nl:8000/v1
policy:
  name: ghidra                 # custom preset name; built-in names rejected
  description: Ghidra sandbox  # optional, <= 240 characters
  shares:                      # optional; same schema as policy.json
    - name: work
      source: /home/me/work
      mode: rw
  network:
    - action: allow
      cidr: 0.0.0.0/0
      ports: [80, 443, 8000]
  usb:
    - vendor: "1234"
      product: "abcd"
      port: "1-2"
  port_forwards:
    - host_port: 18080
      guest_address: 127.0.0.1
      guest_port: 8000
```

Unknown top-level or section keys are rejected. The policy section follows the
same rules as `policy.json` (share names/sources, network actions/ports, USB
vendor/product, and port forwards); `ompbox import` validates it through
`policy.NormalizePreset` before writing anything. Share sources are syntax-checked at import time and
must exist when the preset is applied to an instance.

## Lifecycle, data paths, and supervisor

Data root:

1. `OMPBOX_DATA_ROOT` (if absolute)
2. `$XDG_DATA_HOME/ompbox` (if `XDG_DATA_HOME` is absolute)
3. `~/.local/share/ompbox`

Each instance directory contains immutable `instance.json`, durable
`policy.json`, the qcow2 overlay, the per-instance SSH key, known-hosts file,
and seed ISO. Built images live under `images/` with `guest.qcow2` and
`manifest.json`; saved OMP config profiles live in `omp-profiles.json`. Data
and runtime directories are mode 0700; sockets are mode 0600.

Runtime root fallback order:

1. `OMPBOX_RUNTIME_ROOT` (if absolute)
2. `$XDG_RUNTIME_DIR/ompbox`
3. `/run/user/<uid>/ompbox` (if writable)
4. `$TMPDIR/ompbox-<uid>`

Supervisor behavior:

- A client connects to the instance control socket. If no supervisor is
  running, it acquires the per-instance `flock`, spawns
  `ompbox __supervise NAME` in a new session detached from the terminal,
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
`scripts/80-ompbox-host-usb.rules`. It is **never installed
automatically**. Replace `@USER@` with your login name:

```sh
sed "s/@USER@/$(id -un)/g" scripts/80-ompbox-host-usb.rules \
  | sudo tee /etc/udev/rules.d/80-ompbox-host-usb.rules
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
  (10.0.2.100:3128) and DNS-over-TCP gateway (10.0.2.100:5353). Rules have an
  action (`allow`/`deny`) and target a host (hostname, wildcard, or exact IPv4)
  or IPv4 network CIDR, plus explicit ports. Precedence is host layer before
  network layer, with deny beating allow inside each layer and unmatched
  destinations denied; host rules therefore override network denies, including
  for private/loopback addresses when explicitly allowed. No TLS termination
  or certificate installation is performed. DNS answers A queries when a host
  allow or network allow makes the destination potentially reachable (TTL
  capped at 60 s) and returns addresses permitted by host/network coverage.
  Local port forwards are separate host-side TCP listeners managed through
  the instance SSH transport. Each binds only `127.0.0.1:<host_port>` and
  forwards accepted connections to `<guest_address>:<guest_port>` inside the
   VM. They are persisted in `policy.json` and presets/manifests. The forwarding
   configuration is independent of outbound network-rule precedence; normal
   guest networking and QEMU restrictions still apply to non-loopback targets.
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
