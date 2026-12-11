#!/bin/sh
set -e

# deb: "remove" | "upgrade"; rpm: 0 = remove, 1 = upgrade.
case "$1" in
remove | 0)
	systemctl disable --now dv-signer.service || true
	;;
esac
