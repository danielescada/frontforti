#!/bin/sh
set -eu
exec unshare --user --map-root-user --net -- sh -ec '
  ip link set lo up
  exec python3 -B -m tests.loopback "$1"
' sh "${1:-/usr/bin/openfortivpn}"
