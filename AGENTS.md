# AGENTS.md

## What this repo is

`ompbox` runs one `omp` (oh-my-pi) instance inside one rootless QEMU/KVM VM on
Linux x86_64. The host has no daemon, systemd unit, D-Bus dependency, or root
requirement. A per-instance supervisor runs on demand and exposes a private
Unix control socket. A host TUI manages filesystem, network, USB, presets, and
OMP config profiles live while the VM keeps running; `omp` itself is reached
through SSH via `ompbox attach`/`ompbox exec`.

The same Go binary runs on the host and inside the guest. Hidden subcommands
(`guest`, `netproxy`, `__omp-client`, `__omp-session-daemon`, `__supervise`,
`__bridge`, `__connect-service`) implement guest helpers, the supervisor, and
host relay helpers.

## Quick commands

From the repository root:

```sh
go build -o ompbox ./cmd/ompbox       # host binary (use CGO_ENABLED=0 for static)
go test ./...                         # all unit tests
./ompbox doctor                       # host prerequisites + guest image check
./ompbox                              # manager TUI
scripts/build-image.sh                # build guest image + manifest
python3 scripts/tui-pty-smoke.py      # PTY acceptance test for the TUI
```

Guest image build options: `scripts/build-image.sh --omp-config PATH
[--models-config PATH]`. Full image builds require KVM, network access unless
cached, `omp` on `PATH` or `OMP_BIN`, QEMU, `mkisofs`, OpenSSH, and Go. See
`README.md` for all environment overrides. The built image and manifest live
under the data root at `images/guest.qcow2` and `images/manifest.json`.

## Execution flow

1. CLI/TUI resolves `DATA_ROOT` (`OMPBOX_DATA_ROOT`, `XDG_DATA_HOME/ompbox`,
   `~/.local/share/ompbox`) and `RUNTIME_ROOT` (`OMPBOX_RUNTIME_ROOT`,
   `XDG_RUNTIME_DIR/ompbox`, `/run/user/<uid>/ompbox`, temp fallback).
2. `internal/control.Connect` dials the instance control socket. If no
   supervisor is running, it acquires the per-instance flock, spawns `ompbox
   __supervise NAME` detached, and waits for the socket. Only the lock holder
   removes a stale socket. The supervisor inherits the locked fd as fd 3.
3. `internal/host.Supervisor` owns durable policy reconciliation, per-instance
   state, events, and mutation ordering. Requests mutate desired state, save
   `policy.json` atomically, then reconcile the running VM. Conflicting work is
   serialized; failures are recorded in item status/events.
4. `internal/host.Engine` implements `VMBackend`: starts QEMU/KVM, connects QMP
   and QGA, starts host egress/DNS listeners, hotplugs virtiofsd shares via QMP
   and guest mount commands over QGA, and attaches/detaches USB devices.
5. The guest runs Debian 13 with `qemu-guest-agent`, an unprivileged
   `netproxy` service, and the staged `ompbox`/`omp` binaries. The per-instance
   cloud-init seed creates only user `omp` with the host user's numeric UID/GID,
   configures SSH, and installs OMP config/models into user-owned
   `/home/omp/.omp/agent/`.

Supervisor lifecycle: a running VM keeps it alive with no clients; when the VM
is stopped and the last persistent client closes, it exits. A TUI keeps a
persistent connection. QEMU and helpers receive parent-death SIGKILL.

## Repository map

| Path | Responsibility |
| --- | --- |
| `cmd/ompbox/` | CLI entrypoint, hidden host/guest subcommands, SSH attach/bridge, doctor, supervisor bootstrap. |
| `internal/paths/` | Data/runtime roots, file/socket paths, private-directory validation, version. |
| `internal/protocol/` | JSON control protocol structs, methods, snapshots, item/USB statuses. |
| `internal/control/` | Control client, one-shot/persistent connections, supervisor flock/spawn, socket serving. |
| `internal/policy/` | Policy schema, normalization/validation, network/filesystem/USB matching, generation/apply helpers, built-in presets. |
| `internal/store/` | Instance creation/loading/destroy, atomic JSON writes, seed ISO/cloud-init generation, policy/preset/OMP-profile persistence. |
| `internal/host/supervisor.go` | Control request handlers, state machine, reconciliation loop, events/errors, shutdown/destroy logic. |
| `internal/host/engine.go` | QEMU lifecycle, QMP/QGA operations, share hotplug/revoke, USB attach, SSH proxy bridge, guest file reads. |
| `internal/host/egress.go`, `dns.go` | Host-side HTTP/CONNECT egress proxy and DNS gateway enforcing network policy; active flow accounting. |
| `internal/host/virtiofsd.go` | virtiofsd discovery/capability selection, AppArmor profile launch, UID/GID map args. |
| `internal/qmp/`, `internal/qga/` | Minimal QMP and QEMU guest-agent clients. |
| `internal/guest/` | Guest-side binary commands: mount/revoke helper, transparent netproxy/DNS forwarder, persistent OMP PTY session broker/client. |
| `internal/tui/` | Bubble Tea manager, policy screen, OMP profile screens, forms, directory browser, confirmations, action bar/layout helpers. |
| `internal/usb/` | Sysfs USB scanning, rule matching, HID/storage classification. |
| `guest/` | Files baked into the guest image: nftables rules, network setup, systemd units, proxy env, udev rule. |
| `scripts/` | Image builder, TUI PTY smoke test, host USB udev sample. |
| `README.md` | User-facing behavior and security model; keep it in sync with user-visible changes. |

## Data and runtime layout

- `DATA_ROOT/<instance>/`: `instance.json` (immutable spec), `policy.json`
  (durable desired state), `overlay.qcow2`, `id_ed25519`, `known_hosts`,
  `seed.iso`, and logs (`qemu.log`, `serial.log`, `helpers.log`,
  `supervisor.log`).
- `DATA_ROOT/images/`: built `guest.qcow2` + `manifest.json`.
- `DATA_ROOT/presets.json` and `DATA_ROOT/omp-profiles.json` (mode 0600).
- `RUNTIME_ROOT/<instance>/`: `control.sock`, `qmp.sock`, `qga.sock`,
  `ssh.sock`, `egress.sock`, `dns.sock`, `fs-<slot>.sock`,
  `supervisor.lock`, all private (0600 files/sockets, 0700 dirs).

## Important architecture and invariants

- **Host-side enforcement:** filesystem grants, network rules, and USB
  authorization are enforced on the host. Guest nftables/netproxy provide
  transparent routing/plumbing, not the final security boundary.
- **Filesystem:** each share is its own `virtiofsd --sandbox=namespace
  --cache=auto`; RO shares use `--readonly`. Guest path is always
  `/mnt/omp/<name>`. Max 16 share slots. Removing/downgrading revokes guest
  access before changing the backend. Cloud-init keeps guest `omp` UID/GID
  numerically equal to the invoking host user so shared-file ownership works.
- **virtiofsd environment:** newer virtiofsd binaries under Ubuntu 24.04 need
  the `virtiofsd` AppArmor profile transition (`aa-exec -p virtiofsd` when
  available) and explicit same-UID/GID namespace maps; otherwise
  `CleanMount` fails or guest ownership changes. Keep this behavior in
  `internal/host/virtiofsd.go`.
- **QEMU 8.2 SSH bridge:** `hostfwd=unix:...` is unsupported. The engine binds
  an ephemeral `127.0.0.1` TCP port for SSH and bridges it to the per-instance
  0600 `ssh.sock`; `ompbox __bridge` connects ssh's `ProxyCommand` to that
  socket. Do not replace this with Unix hostfwd.
- **Networking:** QEMU user networking uses `restrict=on`, with two `guestfwd`
  channels to supervisor egress/DNS sockets. Guest nftables redirects `omp`
  TCP to local netproxy, which connects to the host proxy using original
  destination; DNS is served through the host DNS gateway. IPv4/TCP only; host
  policy precedence is host rules before network rules, deny before allow,
  unmatched denied. Existing flows are rechecked/closes on policy change.
- **OMP config/models:** image defaults live at `/etc/ompbox/omp-config.yml` and
  `/etc/ompbox/omp-models.yml`; profile defaults are embedded as base64 in
  cloud-init `write_files`. First boot installs them to
  `/home/omp/.omp/agent/{config.yml,models.yml}` owned by sandbox user `omp`.
  Never create `/home/omp/.omp` root-owned.
- **OMP attach:** `__omp-client` talks to a guest-side persistent PTY session
  broker (`__omp-session-daemon`), so Ctrl-D detaches while `omp` keeps running.
  `exec` bypasses the PTY/session broker and propagates exit status.
- **Policy model:** shares, network rules, and USB rules each carry stable
  IDs derived from semantic content; `policy.Normalize`/`ValidateAll` owns
  canonical form. Mutations bump generation and persist before applying live.
- **TUI:** Bubble Tea models are state machines; side effects are `tea.Cmd`s
  against `control.Client`/store. Confirmations default to No. Action bars
  reserve space and must stay visible at narrow sizes/errors. Tests assert
  rendered plain text via `stripANSI`, so preserve labels/contextual buttons.
- **Security/permissions:** no root on host. Sockets 0600, data/runtime dirs
  0700. USB access uses invoking user permissions; optional udev rule is never
  installed automatically. Guest proxy runs as `netproxy` with only
  `CAP_NET_BIND_SERVICE`/`CAP_NET_ADMIN`.

## How to make common changes

- **New control operation:** add method/params in `internal/protocol`, handle
  it in `Supervisor.handleLocked`, add any `VMBackend` methods to both
  `internal/host/engine.go` and `fakeBackend` in `supervisor_test.go`, then wire
  TUI/client calls.
- **New policy field/rule behavior:** update `internal/policy` types,
  normalization, semantic keys/IDs, matching/precedence helpers, apply helpers,
  then engine enforcement, TUI forms/tabs, store/seed handling if needed, and
  tests. Check `policy` package tests for precedence/port-range invariants.
- **Instance creation/seed changes:** update `CreateParams`, `ValidateSpec`,
  `CreateInstance`, `buildSeedUserData` in `internal/store/store.go`, and TUI
  form/manager calls. Keep cloud-config valid and preserve uid/gid ownership.
- **Guest image/plumbing changes:** update `guest/` files and/or `internal/guest`
  plus `scripts/build-image.sh` staging/install lists; rebuild image to verify.
  Remember the guest binary is a static build of this same repo.
- **TUI changes:** respect manager ↔ policy ↔ OMP profiles focus/overlay state,
  busy-action locking, confirmation defaults, persistent errors/status, and
  the bottom action bar contract. Extend `internal/tui/*_test.go` and run the
  PTY smoke test for layout/navigation changes.

## Testing and verification

- Fast default verification: `gofmt -w cmd internal`, `go test ./...`,
  `go build -o ompbox ./cmd/ompbox`.
- Package tests are unit-level; `internal/host` uses injectable `fakeBackend`,
  `internal/host/egress_test.go` uses fake resolver/dialer, and TUI tests drive
  models without a real terminal.
- `python3 scripts/tui-pty-smoke.py` builds the binary if needed and drives a
  real PTY at 80x24/40x12 with a placeholder image; it does not boot a VM.
- Full VM integration requires a built guest image, `/dev/kvm`, and host tools;
  use `./ompbox doctor`, create/start an instance, verify shares, network,
  attach, and OMP config reads as relevant.
- There is no Makefile/linter config checked in; follow `gofmt` and existing
  package patterns. Update `README.md` when behavior, CLI, flags, or security
  properties change.
