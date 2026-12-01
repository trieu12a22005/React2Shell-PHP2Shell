#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "### fix broken first"
apt-get -f install -y -q >/dev/null 2>&1 || true
apt-get install -y -q build-essential autoconf bison re2c pkg-config >/dev/null
gcc --version | head -1
echo READY
