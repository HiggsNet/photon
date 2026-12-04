#!/usr/bin/env bash
# Run as root inside a disposable Arch Linux environment.
set -euo pipefail

if [[ $# != 1 ]]; then
  printf 'Usage: %s ARCH_RELEASE_DIRECTORY\n' "$0" >&2
  exit 2
fi

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
assets=$(cd "$1" && pwd)
work=$(mktemp -d)
bird_pid=
trap 'if [[ -n $bird_pid ]]; then kill "$bird_pid" 2>/dev/null || true; fi; rm -rf -- "$work"' EXIT

# Supply the release files locally while exercising the real installer and pacman.
mkdir "$work/bin" "$work/assets"
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
case "$3" in
  https://github.com/HiggsNet/photon/releases/download/v0.0.0/*)
    cp "$PHOTON_TEST_ASSETS/${3##*/}" "$2"
    ;;
  *) echo "unexpected release URL: $3" >&2; exit 1 ;;
esac
EOF
chmod +x "$work/bin/curl"
export PATH="$work/bin:$PATH"
export PHOTON_TEST_ASSETS="$work/assets"
cp "$assets"/*.pkg.tar.zst "$assets/photon-arch-x86_64.sha256" "$PHOTON_TEST_ASSETS/"
asset=bird2-photon-arch-x86_64.pkg.tar.zst
printf 'corrupt\n' >> "$PHOTON_TEST_ASSETS/$asset"
if sh "$repo/contrib/install.sh" --version v0.0.0 > "$work/bad-checksum.log" 2>&1; then
  printf 'The installer accepted a corrupted package.\n' >&2
  exit 1
fi
grep -F 'Arch package SHA256 verification failed' "$work/bad-checksum.log"
test -z "$(pacman -Q photon-bin bird2-photon 2>/dev/null || true)"
cp "$assets/$asset" "$PHOTON_TEST_ASSETS/$asset"

cat "$repo/contrib/install.sh" | sh -s -- --version v0.0.0 --admin --enable-service
pacman -Q photon-bin bird2-photon bird
pacman -Qo /usr/bin/photon /usr/bin/photon-services /usr/bin/bird /usr/lib/photon/bird/bird
photon version
photon-services validate --help > "$work/services-help.log" 2>&1 || true
grep -F 'service manifest path' "$work/services-help.log"
systemctl is-enabled photon.service photon-admin.service
systemd-analyze verify photon.service photon-admin.service

cat > "$work/babel.conf" <<'EOF'
router id 192.0.2.1;
protocol babel {
  etx loss scale 128;
  hysteresis margin 24;
  ipv6 { import all; export none; };
}
EOF
bird_path=$(sed -n 's/^Environment=PATH=//p' /usr/lib/systemd/system/photon.service)
test "$(PATH="$bird_path" command -v bird)" = /usr/lib/photon/bird/bird
PATH="$bird_path" bird -f -s "$work/bird.ctl" -c "$work/babel.conf" &
bird_pid=$!
for _ in {1..50}; do
  [[ ! -S $work/bird.ctl ]] || break
  sleep 0.1
done
PATH="$bird_path" birdc -s "$work/bird.ctl" show status
test "$(readlink "/proc/$bird_pid/exe")" = /usr/lib/photon/bird/bird
PATH="$bird_path" birdc -s "$work/bird.ctl" down
wait "$bird_pid"
bird_pid=

printf '\n# Keep existing admin settings\n' >> /etc/photon/admin/config.yaml
cp /etc/photon/admin/config.yaml "$work/admin.yaml"
sh "$repo/contrib/update.sh" --version v0.0.0 --admin
cmp "$work/admin.yaml" /etc/photon/admin/config.yaml
pacman -Qk photon-bin bird2-photon bird
