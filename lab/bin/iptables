#!/bin/sh
# Stands in for the real iptables on the host. Logs what it was asked
# to do instead of touching any real firewall table.
echo "[fake iptables] $*" >> /var/log/firewall-calls.log
