#!/bin/sh
set -eu

# Wait briefly for cloud-init to create the per-instance omp user so nft can
# resolve the socket UID name when loading the ruleset.
i=0
while ! getent passwd omp >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
        echo "omp-sandbox-net-setup: user omp not found" >&2
        exit 1
    fi
    sleep 1
done

# QEMU user networking with restrict=on intentionally omits the DHCP router
# option. A default route is still needed so guest TCP connect() reaches the
# nftables output redirector; QEMU's restrict=on and the rules below remain the
# boundary for any packet that is not redirected to the local netproxy.
i=0
iface=""
while [ -z "$iface" ]; do
    iface="$(ip -o -4 addr show scope global 2>/dev/null | awk 'NR==1 {print $2}')"
    [ -n "$iface" ] && break
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
        echo "omp-sandbox-net-setup: no global IPv4 interface found" >&2
        exit 1
    fi
    sleep 1
done
ip route replace default via 10.0.2.2 dev "$iface"

# Static loopback DNS. Remove any symlink (e.g. from a resolver package) first.
rm -f /etc/resolv.conf
cat > /etc/resolv.conf <<'EOF'
nameserver 127.0.0.1
options timeout:2 attempts:2
EOF
chmod 0644 /etc/resolv.conf

# Make the oneshot service re-runnable without requiring a clean boot.
rm -f /run/omp-sandbox-net.ready
nft delete table ip omp_sandbox 2>/dev/null || true
nft -f /etc/omp-sandbox/net.nft
touch /run/omp-sandbox-net.ready
