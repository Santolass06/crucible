#!/usr/bin/env bash
set -euo pipefail
ACTION="${1:-status}"
case "$ACTION" in
  start)
    sudo modprobe mac80211_hwsim radios=2
    iw dev
    ;;
  stop)
    sudo modprobe -r mac80211_hwsim
    ;;
  status)
    lsmod | grep mac80211_hwsim || true
    iw dev
    ;;
  *)
    printf '%s\n' "usage: $0 start|stop|status" >&2
    exit 2
    ;;
esac
