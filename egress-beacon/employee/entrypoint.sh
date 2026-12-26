#!/bin/sh
# 员工机启动入口：先上出网白名单，再保持容器存活等实验。
set -e

/opt/employee/firewall.sh

echo "[employee] firewall up. container stays alive for experiments." >&2
exec sleep infinity
