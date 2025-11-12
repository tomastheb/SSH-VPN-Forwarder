#!/usr/bin/env sh
set -eu
install -d -m 700 /home/root/.ssh
if [ ! -f /home/root/.ssh/web-gui-key ]; then
  cp /opt/seed/web-gui-key /home/root/.ssh/web-gui-key
  cp /opt/seed/web-gui-key.pub /home/root/.ssh/web-gui-key.pub || true
  chmod 600 /home/root/.ssh/web-gui-key
  chmod 644 /home/root/.ssh/web-gui-key.pub || true
  echo "Seeded SSH key into /home/root/.ssh (private volume)."
fi
exec "$@"
