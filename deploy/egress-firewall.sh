#!/bin/sh
# Egress filter for the compose "egress" network (bridge cata-egress): API nodes and workers reach the public internet,
# but not private ranges, the Docker host itself or cloud metadata (roadmap 2.2). The app already refuses these
# addresses (app/net.py); this is the second layer, for code that doesn't go through it: Chromium, git, Nuclei, a bug.
#
#   sudo deploy/egress-firewall.sh apply     install or refresh the rules (idempotent)
#   sudo deploy/egress-firewall.sh remove    take them out
#
# CATAPHRACT_EGRESS_ALLOW: space-separated addresses or CIDRs to let through anyway, such as the sandbox runner
# (10.0.5.7/32) or a self-hosted GitLab. The host's DNS resolvers are allowed on port 53 only.
# Rules don't survive a reboot: run "apply" from a systemd unit after docker.service (docs/OPERATIONS.md).
# IPv4 only; compose networks here have no IPv6.
set -eu
IF=${CATAPHRACT_EGRESS_IF:-cata-egress}
CHAIN=CATAPHRACT-EGRESS
HOST_CHAIN=CATAPHRACT-EGRESS-HOST
BLOCKED="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4"
REJECT="REJECT --reject-with icmp-admin-prohibited"

resolvers() {
  for f in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
    [ -r "$f" ] || continue
    awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 ~ /^[0-9.]+$/ {print $2}' "$f"
  done | sort -u
}

remove() {
  while iptables -D DOCKER-USER -i "$IF" -j "$CHAIN" 2>/dev/null; do :; done
  while iptables -D INPUT -i "$IF" -j "$HOST_CHAIN" 2>/dev/null; do :; done
  for c in "$CHAIN" "$HOST_CHAIN"; do iptables -F "$c" 2>/dev/null || true; iptables -X "$c" 2>/dev/null || true; done
}

apply() {
  iptables -n -L DOCKER-USER >/dev/null 2>&1 || { echo "no DOCKER-USER chain: start Docker first" >&2; exit 1; }
  remove
  iptables -N "$CHAIN"
  iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  for a in ${CATAPHRACT_EGRESS_ALLOW:-}; do iptables -A "$CHAIN" -d "$a" -j RETURN; done
  for r in $(resolvers); do
    iptables -A "$CHAIN" -d "$r" -p udp --dport 53 -j RETURN
    iptables -A "$CHAIN" -d "$r" -p tcp --dport 53 -j RETURN
  done
  for n in $BLOCKED; do iptables -A "$CHAIN" -d "$n" -j $REJECT; done
  iptables -I DOCKER-USER 1 -i "$IF" -j "$CHAIN"
  # Connections to the host's own addresses (its LAN address, the bridge gateway) never reach DOCKER-USER.
  iptables -N "$HOST_CHAIN"
  iptables -A "$HOST_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  for r in $(resolvers); do iptables -A "$HOST_CHAIN" -d "$r" -p udp --dport 53 -j RETURN; done
  iptables -A "$HOST_CHAIN" -j $REJECT
  iptables -I INPUT 1 -i "$IF" -j "$HOST_CHAIN"
  echo "egress filter on $IF: $(echo $BLOCKED | wc -w) ranges blocked; allowed: ${CATAPHRACT_EGRESS_ALLOW:-none}; resolvers: $(resolvers | tr '\n' ' ')"
}

case "${1:-}" in
  apply) apply ;;
  remove) remove; echo "egress filter removed from $IF" ;;
  *) echo "usage: $0 apply|remove" >&2; exit 2 ;;
esac
