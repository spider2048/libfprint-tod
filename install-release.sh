set -euo pipefail
set -xv

sudo rm -fr /opt/libfprint-tod/libs
sudo cp -r ./release /opt/libfprint-tod/libs

sudo systemctl kill -s SIGKILL fprintd.service || true
sudo systemctl daemon-reload
sudo systemctl start fprintd.service
