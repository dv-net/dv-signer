#!/bin/sh
set -e

systemd-sysusers /usr/lib/sysusers.d/dv-signer.conf
chown root:dv-signer /etc/dv-signer
chmod 0750 /etc/dv-signer
chmod 0640 /etc/dv-signer/config.template.yaml
chgrp dv-signer /etc/dv-signer/config.template.yaml
systemctl daemon-reload
systemctl restart systemd-journald || true

if [ -f /etc/dv-signer/config.yaml ]; then
	systemctl enable dv-signer.service
	systemctl try-restart dv-signer.service
else
	echo "dv-signer: create /etc/dv-signer/config.yaml (see config.template.yaml), then:"
	echo "  systemctl enable --now dv-signer && dv-signer admin init"
fi
