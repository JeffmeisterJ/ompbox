#!/usr/bin/env bash
set -euo pipefail

# Build the ompbox guest image and its manifest.
#
# Output:
#   ${OMPBOX_DATA_ROOT:-${XDG_DATA_HOME:-$HOME/.local/share}/ompbox}/images/guest.qcow2
#   .../images/manifest.json
#
# Environment overrides:
#   OMPBOX_DATA_ROOT  Absolute data root override (default XDG data path).
#   OMP_BIN                Path to the omp binary (default: `command -v omp`).
#   BASE_IMAGE_URL         Debian genericcloud qcow2 URL.
#   SHA512SUMS_URL         URL of the matching SHA512SUMS file.
#   BASE_IMAGE_SHA512      Expected base image SHA512 (skips SHA512SUMS lookup).
#   BASE_IMAGE_FILE        Use an already-downloaded base qcow2 instead of downloading.
#   OMPBOX_CACHE_DIR  Cache directory for downloaded base images.
#   BUILD_MEMORY_MIB       Build VM memory (default 2048).
#   BUILD_VCPUS            Build VM vCPUs (default 2).
#   BUILD_DISK_GIB         Build VM overlay disk size in GiB (default 20).

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() {
    printf 'build-image: error: %s\n' "$*" >&2
    exit 1
}

log() {
    printf 'build-image: %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: scripts/build-image.sh [--omp-config PATH] [--models-config PATH]
                              [--config-hash SHA256]

Build the ompbox guest image and manifest.

Options:
  --omp-config PATH      Copy PATH to the guest as the default OMP config
                         (/etc/ompbox/omp-config.yml). New sandboxes use it
                         unless an OMP profile is selected in the TUI.
  --models-config PATH   Copy PATH to the guest as the default OMP model config
                         (/etc/ompbox/omp-models.yml). New sandboxes use it
                         unless an OMP profile is selected in the TUI.
  --config-hash SHA256   Record SHA256 of the staged OMP config/models content
                         in manifest.json (omp_config_sha256). Callers use it
                         to skip rebuilds when the content is unchanged.
  -h, --help             Show this help.

Environment overrides are documented in README.md.
EOF
}

OMP_CONFIG=""
OMP_MODELS_CONFIG=""
CONFIG_HASH=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --config-hash)
            [ "$#" -ge 2 ] || die "--config-hash requires a value"
            CONFIG_HASH="$2"
            shift 2
            ;;
        --config-hash=*)
            CONFIG_HASH="${1#*=}"
            shift
            ;;
        --omp-config)
            [ "$#" -ge 2 ] || die "--omp-config requires a path"
            OMP_CONFIG="$2"
            shift 2
            ;;
        --omp-config=*)
            OMP_CONFIG="${1#*=}"
            shift
            ;;
        --models-config|--omp-models-config)
            [ "$#" -ge 2 ] || die "$1 requires a path"
            OMP_MODELS_CONFIG="$2"
            shift 2
            ;;
        --models-config=*|--omp-models-config=*)
            OMP_MODELS_CONFIG="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1 (try --help)"
            ;;
    esac
done

resolve_input_file() {
    local flag="$1" path="$2"
    [ -f "$path" ] || die "$flag file not found: $path"
    [ -r "$path" ] || die "$flag file is not readable: $path"
    printf '%s\n' "$(cd "$(dirname "$path")" && pwd)/$(basename "$path")"
}

if [ -n "$OMP_CONFIG" ]; then
    OMP_CONFIG="$(resolve_input_file --omp-config "$OMP_CONFIG")"
fi
if [ -n "$OMP_MODELS_CONFIG" ]; then
    OMP_MODELS_CONFIG="$(resolve_input_file --models-config "$OMP_MODELS_CONFIG")"
fi
if [ -n "$CONFIG_HASH" ]; then
    [[ "$CONFIG_HASH" =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid --config-hash: $CONFIG_HASH"
    CONFIG_HASH="$(printf '%s' "$CONFIG_HASH" | tr 'A-F' 'a-f')"
fi

# Data root, matching internal/paths.DataRoot.
if [ -n "${OMPBOX_DATA_ROOT:-}" ]; then
    case "$OMPBOX_DATA_ROOT" in
        /*) DATA_ROOT="$OMPBOX_DATA_ROOT" ;;
        *) die "OMPBOX_DATA_ROOT must be an absolute path" ;;
    esac
elif [ -n "${XDG_DATA_HOME:-}" ] && [[ "$XDG_DATA_HOME" = /* ]]; then
    DATA_ROOT="$XDG_DATA_HOME/ompbox"
else
    [ -n "${HOME:-}" ] || die "HOME is not set"
    DATA_ROOT="$HOME/.local/share/ompbox"
fi
IMAGES_DIR="$DATA_ROOT/images"
FINAL_IMAGE="$IMAGES_DIR/guest.qcow2"
FINAL_MANIFEST="$IMAGES_DIR/manifest.json"

BASE_IMAGE_URL="${BASE_IMAGE_URL:-${DEBIAN_IMAGE_URL:-${IMAGE_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2}}}"
BASE_IMAGE_SHA512_OVERRIDE="${BASE_IMAGE_SHA512:-${DEBIAN_IMAGE_SHA512:-${IMAGE_SHA512:-}}}"
BASE_IMAGE_FILE_OVERRIDE="${BASE_IMAGE_FILE:-${DEBIAN_IMAGE_FILE:-${IMAGE_FILE:-}}}"
SHA512SUMS_URL="${SHA512SUMS_URL:-${DEBIAN_SHA512SUMS_URL:-${BASE_IMAGE_URL%/*}/SHA512SUMS}}"

OMP_BIN="${OMP_BIN:-}"
if [ -z "$OMP_BIN" ]; then
    OMP_BIN="$(command -v omp || true)"
fi
[ -n "$OMP_BIN" ] || die "omp binary not found; install omp or set OMP_BIN"
[ -f "$OMP_BIN" ] || die "OMP_BIN is not a regular file: $OMP_BIN"
[ -x "$OMP_BIN" ] || die "OMP_BIN is not executable: $OMP_BIN"

for tool in go curl sha512sum sha256sum qemu-img qemu-system-x86_64 mkisofs ssh ssh-keygen tar python3 timeout awk sed grep head tail tr cut stat install mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die "required host tool not found: $tool"
done

if [ ! -e /dev/kvm ] || [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    die "KVM unavailable: /dev/kvm must exist and be readable/writable by the current user"
fi
if ! qemu-system-x86_64 -accel help 2>/dev/null | grep -qw kvm; then
    die "qemu-system-x86_64 does not support KVM acceleration"
fi
[ -d "$ROOT/cmd/ompbox" ] || die "missing $ROOT/cmd/ompbox (run from a complete repository)"

for f in \
    guest/netproxy.service \
    guest/net.nft \
    guest/net-setup.sh \
    guest/80-ompbox-usb.rules \
    guest/proxy-env.sh \
    guest/ompbox-net.service; do
    [ -f "$ROOT/$f" ] || die "missing repository file: $f"
done

BUILD_MEMORY_MIB="${BUILD_MEMORY_MIB:-2048}"
BUILD_VCPUS="${BUILD_VCPUS:-2}"
BUILD_DISK_GIB="${BUILD_DISK_GIB:-20}"
for pair in "BUILD_MEMORY_MIB=$BUILD_MEMORY_MIB" "BUILD_VCPUS=$BUILD_VCPUS" "BUILD_DISK_GIB=$BUILD_DISK_GIB"; do
    [[ "${pair#*=}" =~ ^[1-9][0-9]*$ ]] || die "invalid numeric setting ${pair%%=*}=${pair#*=}"
done

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ompbox-build.XXXXXX")"
chmod 0700 "$BUILD_DIR"
STAGE="$BUILD_DIR/stage"
QEMU_PID=""
CACHE_TMP=""
TMP_IMAGE=""
TMP_MANIFEST=""

cleanup() {
    local status=$?
    trap - EXIT
    set +e
    if [ -n "${QEMU_PID:-}" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill -TERM "$QEMU_PID" 2>/dev/null
        for ((i = 0; i < 25; i++)); do
            kill -0 "$QEMU_PID" 2>/dev/null || break
            sleep 0.2
        done
        kill -KILL "$QEMU_PID" 2>/dev/null
    fi
    if [ "$status" -ne 0 ]; then
        if [ -f "$BUILD_DIR/serial.log" ]; then
            printf '%s\n' '--- guest serial log (tail) ---' >&2
            tail -n 60 "$BUILD_DIR/serial.log" >&2
        fi
        if [ -f "$BUILD_DIR/qemu.err" ]; then
            printf '%s\n' '--- qemu stderr (tail) ---' >&2
            tail -n 40 "$BUILD_DIR/qemu.err" >&2
        fi
    fi
    [ -n "${CACHE_TMP:-}" ] && rm -f "$CACHE_TMP"
    [ -n "${TMP_IMAGE:-}" ] && rm -f "$TMP_IMAGE"
    [ -n "${TMP_MANIFEST:-}" ] && rm -f "$TMP_MANIFEST"
    rm -rf "$BUILD_DIR"
    exit "$status"
}
trap cleanup EXIT

sha512_of() {
    sha512sum "$1" | awk '{print $1}'
}

sha256_of() {
    sha256sum "$1" | awk '{print $1}'
}

normalize_hex() {
    printf '%s' "$1" | tr 'A-F' 'a-f'
}

verify_sha512() {
    local file="$1" expected="$2" actual
    actual="$(sha512_of "$file")"
    if [ "$actual" != "$expected" ]; then
        die "SHA512 mismatch for $file: expected $expected, got $actual"
    fi
}

# Resolve the expected base image checksum.
BASE_SHA512=""
if [ -n "$BASE_IMAGE_SHA512_OVERRIDE" ]; then
    BASE_SHA512="$(normalize_hex "$BASE_IMAGE_SHA512_OVERRIDE")"
else
    log "Fetching SHA512SUMS from $SHA512SUMS_URL"
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
        -o "$BUILD_DIR/SHA512SUMS" "$SHA512SUMS_URL" \
        || die "failed to download $SHA512SUMS_URL"

    names=()
    if [ -n "$BASE_IMAGE_FILE_OVERRIDE" ]; then
        names+=("$(basename "$BASE_IMAGE_FILE_OVERRIDE")")
    fi
    url_name="$(basename "${BASE_IMAGE_URL%%\?*}")"
    names+=("$url_name")

    for name in "${names[@]}"; do
        hash="$(awk -v f="$name" '
            {
                n = $2
                sub(/^\*/, "", n)
                sub(/^\.\//, "", n)
                if (n == f) { print $1; exit }
            }' "$BUILD_DIR/SHA512SUMS" || true)"
        if [ -n "$hash" ]; then
            BASE_SHA512="$(normalize_hex "$hash")"
            break
        fi
    done
    [ -n "$BASE_SHA512" ] || die "no SHA512 entry for $url_name in $SHA512SUMS_URL"
fi
[[ "$BASE_SHA512" =~ ^[0-9a-f]{128}$ ]] || die "invalid base image SHA512: $BASE_SHA512"

# Obtain and verify the base image.
if [ -n "$BASE_IMAGE_FILE_OVERRIDE" ]; then
    [ -f "$BASE_IMAGE_FILE_OVERRIDE" ] || die "base image file not found: $BASE_IMAGE_FILE_OVERRIDE"
    BASE_IMAGE="$(cd "$(dirname "$BASE_IMAGE_FILE_OVERRIDE")" && pwd)/$(basename "$BASE_IMAGE_FILE_OVERRIDE")"
    log "Verifying base image $BASE_IMAGE"
    verify_sha512 "$BASE_IMAGE" "$BASE_SHA512"
    MANIFEST_BASE_URL="file://$BASE_IMAGE"
else
    if [ -n "${OMPBOX_CACHE_DIR:-}" ]; then
        CACHE_DIR="$OMPBOX_CACHE_DIR"
    elif [ -n "${XDG_CACHE_HOME:-}" ] && [[ "$XDG_CACHE_HOME" = /* ]]; then
        CACHE_DIR="$XDG_CACHE_HOME/ompbox"
    else
        [ -n "${HOME:-}" ] || die "HOME is not set"
        CACHE_DIR="$HOME/.cache/ompbox"
    fi
    install -d -m 0700 "$CACHE_DIR/images"
    CACHED="$CACHE_DIR/images/${BASE_SHA512}.qcow2"
    if [ -f "$CACHED" ] && [ "$(sha512_of "$CACHED")" = "$BASE_SHA512" ]; then
        log "Using cached base image $CACHED"
    else
        log "Downloading base image from $BASE_IMAGE_URL"
        CACHE_TMP="$CACHE_DIR/images/.download.$$"
        rm -f "$CACHE_TMP"
        curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 \
            -o "$CACHE_TMP" "$BASE_IMAGE_URL" \
            || die "failed to download $BASE_IMAGE_URL"
        log "Verifying base image SHA512"
        verify_sha512 "$CACHE_TMP" "$BASE_SHA512"
        mv -f "$CACHE_TMP" "$CACHED"
        CACHE_TMP=""
    fi
    BASE_IMAGE="$CACHED"
    MANIFEST_BASE_URL="$BASE_IMAGE_URL"
fi

log "Building static ompbox binary"
(
    cd "$ROOT"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
        -o "$BUILD_DIR/ompbox" ./cmd/ompbox
)
[ -x "$BUILD_DIR/ompbox" ] || die "go build did not produce $BUILD_DIR/ompbox"
SANDBOX_SHA256="$(sha256_of "$BUILD_DIR/ompbox")"
OMP_SHA256="$(sha256_of "$OMP_BIN")"

CREATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

GO_VERSION="$(go version 2>&1 | head -n1 || true)"
QEMU_VERSION="$(qemu-system-x86_64 --version 2>&1 | head -n1 || true)"
QEMU_IMG_VERSION="$(qemu-img --version 2>&1 | head -n1 || true)"
MKISOFS_VERSION="$(mkisofs --version 2>&1 | head -n1 || true)"
SSH_VERSION="$(ssh -V 2>&1 | head -n1 || true)"
SANDBOX_BUILD_VERSION="$(go version "$BUILD_DIR/ompbox" 2>&1 | awk '{print $2}' | head -n1 || true)"
OMP_VERSION="$(timeout 5 "$OMP_BIN" --version 2>&1 | head -n1 || true)"
OMP_VERSION="$(printf '%s' "$OMP_VERSION" | tr -d '\r' | cut -c1-200)"
for var in GO_VERSION QEMU_VERSION QEMU_IMG_VERSION MKISOFS_VERSION SSH_VERSION SANDBOX_BUILD_VERSION OMP_VERSION; do
    if [ -z "${!var}" ]; then
        printf -v "$var" '%s' "unknown"
    fi
done

write_manifest() {
    local out="$1" image_path="$2" image_sha="$3" image_size="$4"
    python3 - "$out" "$image_path" "$image_sha" "$image_size" \
        "$CONFIG_HASH" \
        "$MANIFEST_BASE_URL" "$BASE_SHA512" "$OMP_SHA256" "$SANDBOX_SHA256" "$CREATED_AT" \
        "go=$GO_VERSION" \
        "qemu=$QEMU_VERSION" \
        "qemu_img=$QEMU_IMG_VERSION" \
        "mkisofs=$MKISOFS_VERSION" \
        "ssh=$SSH_VERSION" \
        "sandbox_build=$SANDBOX_BUILD_VERSION" \
        "omp=$OMP_VERSION" <<'PY'
import json
import sys

out = sys.argv[1]
(image_path, image_sha, image_size, config_hash, base_url, base_sha, omp_sha,
 sandbox_sha, created_at) = sys.argv[2:11]
tools = {}
for item in sys.argv[11:]:
    key, _, value = item.partition("=")
    tools[key] = value

manifest = {
    "image_path": image_path,
    "image_sha256": image_sha,
    "image_size": int(image_size),
    "omp_config_sha256": config_hash,
    "base_url": base_url,
    "base_sha512": base_sha,
    "omp_sha256": omp_sha,
    "sandbox_sha256": sandbox_sha,
    "created_at": created_at,
    "tools": tools,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")
PY
}

# Stage everything copied into the guest.
mkdir -p "$STAGE/guest"
install -m 0755 "$BUILD_DIR/ompbox" "$STAGE/ompbox"
install -m 0755 "$OMP_BIN" "$STAGE/omp"
for f in \
    guest/netproxy.service \
    guest/net.nft \
    guest/net-setup.sh \
    guest/80-ompbox-usb.rules \
    guest/proxy-env.sh \
    guest/ompbox-net.service; do
    install -m 0644 "$ROOT/$f" "$STAGE/guest/$(basename "$f")"
done
chmod 0755 "$STAGE/guest/net-setup.sh"
if [ -n "$OMP_CONFIG" ]; then
    install -m 0600 "$OMP_CONFIG" "$STAGE/omp-config.yml"
fi
if [ -n "$OMP_MODELS_CONFIG" ]; then
    install -m 0600 "$OMP_MODELS_CONFIG" "$STAGE/omp-models.yml"
fi

HOST_CA_DIR="${OMPBOX_HOST_CA_DIR:-/usr/local/share/ca-certificates}"
if [ -d "$HOST_CA_DIR" ]; then
    mkdir -p "$STAGE/host-ca"
    for ca in "$HOST_CA_DIR"/*.crt "$HOST_CA_DIR"/*.pem; do
        [ -f "$ca" ] || continue
        install -m 0644 "$ca" "$STAGE/host-ca/$(basename "$ca")"
    done
fi

# The final image digest is only known after sealing, so the guest copy carries
# the same schema with empty image digest fields; the host manifest has them.
write_manifest "$STAGE/manifest.json" "$FINAL_IMAGE" "" 0

cat > "$STAGE/install.sh" <<'INSTALL'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export APT_LISTCHANGES_FRONTEND=none
STAGE=/tmp/ompbox-build

if [ -d "$STAGE/host-ca" ]; then
    install -d -m 0755 /usr/local/share/ca-certificates
    for ca in "$STAGE/host-ca"/*; do
        [ -f "$ca" ] || continue
        install -m 0644 "$ca" /usr/local/share/ca-certificates/
    done
    if command -v update-ca-certificates >/dev/null 2>&1; then
        update-ca-certificates
    else
        cat "$STAGE/host-ca/"* >> /etc/ssl/certs/ca-certificates.crt
    fi
fi

apt-get update
apt-get -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" \
        install -y --no-install-recommends \
    openssh-server qemu-guest-agent nftables ca-certificates curl git \
    build-essential python3 usb.ids usbutils cloud-init linux-image-amd64

# The Debian cloud kernel has CONFIG_USB_SUPPORT=n. USB passthrough requires
# the generic kernel/modules (xhci, usbhid, usb-storage, uas). Install it and
# remove the cloud kernel so GRUB has one unambiguous default.
cloud_kernel_image="linux-image-$(uname -r)"
apt-get purge -y linux-image-cloud-amd64 "$cloud_kernel_image"

# Groups expected by the per-instance cloud-init seed.
for grp in audio video plugdev; do
    getent group "$grp" >/dev/null || groupadd --system "$grp"
done

# Unprivileged account for the guest proxy/DNS helper.
if ! getent group netproxy >/dev/null; then
    groupadd --system netproxy
fi
if ! id -u netproxy >/dev/null 2>&1; then
    useradd --system --gid netproxy --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin netproxy
fi
usermod --shell /usr/sbin/nologin netproxy

install -d -m 0755 /usr/local/libexec /usr/local/bin /etc/ompbox
install -d -m 0755 /etc/systemd/system /etc/udev/rules.d /etc/profile.d
install -d -m 0755 /etc/cloud/cloud.cfg.d /etc/ssh/sshd_config.d /etc/default/grub.d /etc/dhcp
install -d -m 0755 /etc/systemd/system/ssh.service.d
install -d -m 0755 /etc/modules-load.d

cat > /etc/modules-load.d/ompbox.conf <<'EOF'
virtiofs
xhci_pci
EOF

# Generate per-instance SSH host keys in cloud-init's config stage before sshd
# starts (the sealed image has no host keys).
cat > /etc/systemd/system/ssh.service.d/10-ompbox.conf <<'EOF'
[Unit]
After=cloud-config.service
Wants=cloud-config.service
EOF

install -m 0755 "$STAGE/ompbox" /usr/local/libexec/ompbox
install -m 0755 "$STAGE/omp" /usr/local/bin/omp
install -m 0755 "$STAGE/guest/net-setup.sh" /usr/local/libexec/ompbox-net-setup
install -m 0644 "$STAGE/guest/net.nft" /etc/ompbox/net.nft
install -m 0644 "$STAGE/guest/80-ompbox-usb.rules" /etc/udev/rules.d/80-ompbox-usb.rules
install -m 0644 "$STAGE/guest/netproxy.service" /etc/systemd/system/ompbox-netproxy.service
install -m 0644 "$STAGE/guest/ompbox-net.service" /etc/systemd/system/ompbox-net.service
install -m 0644 "$STAGE/guest/proxy-env.sh" /etc/profile.d/ompbox-proxy.sh
install -m 0644 "$STAGE/manifest.json" /etc/ompbox/manifest.json
if [ -f "$STAGE/omp-config.yml" ]; then
    install -m 0600 "$STAGE/omp-config.yml" /etc/ompbox/omp-config.yml
fi
if [ -f "$STAGE/omp-models.yml" ]; then
    install -m 0600 "$STAGE/omp-models.yml" /etc/ompbox/omp-models.yml
fi

# Proxy environment for interactive and non-interactive SSH sessions.
touch /etc/environment
if [ -s /etc/environment ] && [ "$(tail -c 1 /etc/environment | wc -l)" -eq 0 ]; then
    printf '\n' >> /etc/environment
fi
for line in \
    'HTTP_PROXY=http://10.0.2.100:3128' \
    'HTTPS_PROXY=http://10.0.2.100:3128' \
    'http_proxy=http://10.0.2.100:3128' \
    'https_proxy=http://10.0.2.100:3128' \
    'NO_PROXY=localhost,127.0.0.1,10.0.2.100' \
    'no_proxy=localhost,127.0.0.1,10.0.2.100'; do
    grep -qxF "$line" /etc/environment || printf '%s\n' "$line" >> /etc/environment
done

# Cloud-init defaults for instance boots. The per-instance NoCloud seed creates
# the only login user (omp); no default distribution user is created.
cat > /etc/cloud/cloud.cfg.d/99-ompbox.cfg <<'EOF'
# Managed by ompbox image build.
datasource_list: [NoCloud, None]
users: []
disable_root: true
ssh_pwauth: false
manage_resolv_conf: false
ssh_deletekeys: true
ssh_genkeytypes: [ed25519, ecdsa, rsa]
EOF

# Keep DHCP from overwriting the static loopback DNS configuration.
if [ -f /etc/dhcp/dhclient.conf ]; then
    grep -q 'supersede domain-name-servers' /etc/dhcp/dhclient.conf \
        || printf '\nsupersede domain-name-servers 127.0.0.1;\n' >> /etc/dhcp/dhclient.conf
else
    printf 'supersede domain-name-servers 127.0.0.1;\n' > /etc/dhcp/dhclient.conf
fi

# Never let systemd-resolved own /etc/resolv.conf or port 53.
if systemctl list-unit-files systemd-resolved.service 2>/dev/null | grep -q '^systemd-resolved\.service'; then
    systemctl disable --now systemd-resolved.service 2>/dev/null || true
    systemctl mask systemd-resolved.service 2>/dev/null || true
fi

# IPv4-only guest.
cat > /etc/default/grub.d/99-ompbox.cfg <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT ipv6.disable=1"
GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ipv6.disable=1"
EOF
update-grub
grep -q 'ipv6.disable=1' /boot/grub/grub.cfg || {
    echo "install: ipv6.disable=1 missing from /boot/grub/grub.cfg" >&2
    exit 1
}

# Hide other users' processes inside the guest.
touch /etc/fstab
if grep -qE '^[[:space:]]*proc[[:space:]]+/proc[[:space:]]+proc[[:space:]]' /etc/fstab; then
    sed -i -E 's|^([[:space:]]*proc[[:space:]]+/proc[[:space:]]+proc[[:space:]]+)[^[:space:]]+|\1defaults,hidepid=2|' /etc/fstab
else
    printf 'proc /proc proc defaults,hidepid=2 0 0\n' >> /etc/fstab
fi

systemctl daemon-reload
udevadm control --reload-rules 2>/dev/null || true
systemctl enable ssh.service
systemctl enable qemu-guest-agent.service
systemctl enable ompbox-netproxy.service
systemctl enable ompbox-net.service
INSTALL
chmod 0755 "$STAGE/install.sh"

cat > "$STAGE/seal.sh" <<'SEAL'
#!/bin/bash
set -euo pipefail
STAGE=/tmp/ompbox-build
shopt -s nullglob

# Remove build-only SSH access and any default user created by the build boot.
rm -f /root/.ssh/authorized_keys
rm -rf /root/.ssh
for d in /home/*/.ssh; do
    rm -rf "$d"
done
if id -u debian >/dev/null 2>&1; then
    userdel -r debian || true
fi
rm -f /etc/sudoers.d/90-cloud-init-users

# Harden sshd for instances: key-only login as omp, never root.
cat > /etc/ssh/sshd_config.d/00-ompbox.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AllowUsers omp
X11Forwarding no
EOF
chmod 0644 /etc/ssh/sshd_config.d/00-ompbox.conf
sshd -t

# Remove build cloud-init state and logs so each instance starts from its seed.
cloud-init clean --logs --seed 2>/dev/null || cloud-init clean --logs 2>/dev/null || true
rm -rf /var/lib/cloud/* /var/log/cloud-init*.log

# Remove build host keys; cloud-init generates fresh per-instance keys.
rm -f /etc/ssh/ssh_host_*

# Unique machine identity per instance.
: > /etc/machine-id
if [ -L /var/lib/dbus/machine-id ] || [ -e /var/lib/dbus/machine-id ]; then
    : > /var/lib/dbus/machine-id
fi
rm -f /var/lib/systemd/random-seed

# Shell histories and build staging files.
rm -f /root/.*history /root/.lesshst /root/.viminfo /home/*/.*history /home/*/.viminfo 2>/dev/null || true
rm -rf "$STAGE" 2>/dev/null || true

# Package cache.
apt-get clean
rm -rf /var/lib/apt/lists/*

# Ensure cloud-init runs on the next (per-instance) boot.
rm -f /etc/cloud/cloud-init.disabled
systemctl unmask cloud-init-local.service cloud-init.service cloud-config.service cloud-final.service 2>/dev/null || true
systemctl enable cloud-init-local.service cloud-init.service cloud-config.service cloud-final.service 2>/dev/null || true

sync
if ! systemd-run --quiet --collect --unit=ompbox-build-poweroff --on-active=3 \
    /bin/systemctl poweroff 2>/dev/null; then
    setsid sh -c 'sleep 3; systemctl poweroff' </dev/null >/dev/null 2>&1 &
fi
SEAL
chmod 0755 "$STAGE/seal.sh"

# Build VM seed (root SSH with a throwaway key, for provisioning only).
mkdir -p "$BUILD_DIR/seed"
ssh-keygen -q -t ed25519 -N '' -f "$BUILD_DIR/id_ed25519" -C ompbox-build
chmod 0600 "$BUILD_DIR/id_ed25519"
PUBKEY="$(cat "$BUILD_DIR/id_ed25519.pub")"
RAND_ID="$(python3 -c 'import secrets; print(secrets.token_hex(8))')"

cat > "$BUILD_DIR/seed/meta-data" <<EOF
instance-id: ompbox-build-${RAND_ID}
local-hostname: ompbox-build
EOF

cat > "$BUILD_DIR/seed/user-data" <<EOF
#cloud-config
hostname: ompbox-build
disable_root: false
ssh_pwauth: false
growpart:
  mode: auto
  devices: ['/']
resize_rootfs: true
package_update: false
package_upgrade: false
bootcmd:
  - [sh, -c, "mkdir -p /root/.ssh && chmod 700 /root/.ssh && echo '${PUBKEY}' > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys"]
runcmd:
  - [sh, -c, "mkdir -p /root/.ssh && chmod 700 /root/.ssh && echo '${PUBKEY}' > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys"]
EOF

mkisofs -quiet -output "$BUILD_DIR/seed.iso" -volid cidata -joliet -rock \
    "$BUILD_DIR/seed/meta-data" "$BUILD_DIR/seed/user-data"
chmod 0600 "$BUILD_DIR/seed.iso"

log "Creating throwaway overlay (${BUILD_DISK_GIB} GiB virtual disk)"
qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMAGE" "$BUILD_DIR/overlay.qcow2" \
    "${BUILD_DISK_GIB}G" >/dev/null

SSH_PORT="$(python3 - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "failed to pick a local SSH port"

log "Starting build VM (SSH on 127.0.0.1:$SSH_PORT)"
if ! qemu-system-x86_64 \
    -enable-kvm -machine q35 -cpu host \
    -m "$BUILD_MEMORY_MIB" -smp "$BUILD_VCPUS" \
    -display none -name ompbox-build \
    -serial "file:$BUILD_DIR/serial.log" \
    -drive "file=$BUILD_DIR/overlay.qcow2,if=virtio,format=qcow2" \
    -drive "file=$BUILD_DIR/seed.iso,media=cdrom,readonly=on,format=raw" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
    -device virtio-net-pci,netdev=net0 \
    -daemonize -pidfile "$BUILD_DIR/qemu.pid" \
    >"$BUILD_DIR/qemu.out" 2>"$BUILD_DIR/qemu.err"; then
    die "failed to start QEMU build VM"
fi
[ -s "$BUILD_DIR/qemu.pid" ] || die "QEMU did not write a PID file"
QEMU_PID="$(cat "$BUILD_DIR/qemu.pid")"
[[ "$QEMU_PID" =~ ^[0-9]+$ ]] || die "invalid QEMU PID: $QEMU_PID"

SSH_OPTS=(
    -i "$BUILD_DIR/id_ed25519"
    -p "$SSH_PORT"
    -o BatchMode=yes
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o GlobalKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ConnectTimeout=5
    -o IdentitiesOnly=yes
    -o PreferredAuthentications=publickey
)
ssh_root() {
    ssh "${SSH_OPTS[@]}" root@127.0.0.1 "$@"
}

log "Waiting for SSH in build VM"
deadline=$((SECONDS + 300))
until ssh_root true >/dev/null 2>&1; do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        die "build VM exited before SSH became available"
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        die "timed out waiting for SSH in build VM"
    fi
    sleep 2
done

log "Waiting for cloud-init in build VM"
deadline=$((SECONDS + 300))
until ssh_root 'test -f /var/lib/cloud/instance/boot-finished' >/dev/null 2>&1; do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        die "build VM exited during cloud-init"
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        die "timed out waiting for cloud-init in build VM"
    fi
    sleep 2
done

log "Copying staged files into build VM"
tar -C "$STAGE" -cf - . | ssh_root \
    'rm -rf /tmp/ompbox-build && mkdir -p /tmp/ompbox-build && tar -C /tmp/ompbox-build -xf -'

log "Installing guest packages and files"
ssh_root 'bash /tmp/ompbox-build/install.sh'

log "Sealing guest image"
ssh_root 'bash /tmp/ompbox-build/seal.sh'

log "Waiting for build VM to power off"
deadline=$((SECONDS + 180))
while kill -0 "$QEMU_PID" 2>/dev/null && [ "$SECONDS" -lt "$deadline" ]; do
    sleep 1
done
if kill -0 "$QEMU_PID" 2>/dev/null; then
    kill -TERM "$QEMU_PID" 2>/dev/null || true
    sleep 2
    kill -KILL "$QEMU_PID" 2>/dev/null || true
    QEMU_PID=""
    die "build VM did not power off cleanly after sealing"
fi
QEMU_PID=""

log "Converting overlay to standalone guest.qcow2"
install -d -m 0700 "$DATA_ROOT" "$IMAGES_DIR"
TMP_IMAGE="$IMAGES_DIR/.guest.qcow2.tmp.$$"
rm -f "$TMP_IMAGE"
qemu-img convert -O qcow2 "$BUILD_DIR/overlay.qcow2" "$TMP_IMAGE"
if qemu-img info "$TMP_IMAGE" | grep -q '^backing file:'; then
    die "converted image unexpectedly has a backing file"
fi

IMAGE_SHA256="$(sha256_of "$TMP_IMAGE")"
IMAGE_SIZE="$(stat -c %s "$TMP_IMAGE")"

TMP_MANIFEST="$IMAGES_DIR/.manifest.json.tmp.$$"
rm -f "$TMP_MANIFEST"
write_manifest "$TMP_MANIFEST" "$FINAL_IMAGE" "$IMAGE_SHA256" "$IMAGE_SIZE"
chmod 0600 "$TMP_IMAGE" "$TMP_MANIFEST"

mv -f "$TMP_IMAGE" "$FINAL_IMAGE"
TMP_IMAGE=""
mv -f "$TMP_MANIFEST" "$FINAL_MANIFEST"
TMP_MANIFEST=""

log "Wrote $FINAL_IMAGE"
log "Wrote $FINAL_MANIFEST"
printf 'image_path=%s\nimage_sha256=%s\nimage_size=%s\n' \
    "$FINAL_IMAGE" "$IMAGE_SHA256" "$IMAGE_SIZE"
