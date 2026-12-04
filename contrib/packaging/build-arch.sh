#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
  printf 'Usage: %s PHOTON_LINUX_AMD64_ARCHIVE OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
archive_dir=$(cd "$(dirname "$1")" && pwd)
archive=${1##*/}
if [[ ! $archive =~ ^photon-(snapshot|v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?)-linux-amd64\.tar\.gz$ ]]; then
  printf 'Expected a Photon Linux amd64 release archive or snapshot.\n' >&2
  exit 2
fi
export PHOTON_ARCH_TAG=${BASH_REMATCH[1]}
version=${PHOTON_ARCH_TAG#v}
if [[ $version = snapshot ]]; then
  version="$(<"$repo/VERSION")snapshot"
fi
export PHOTON_ARCH_PKGVER=${version/-rc./rc}

# Verify the input using the existing Linux build's checksum file.
digest=$(cd "$archive_dir" && sha256sum "$archive")
if ! printf '%s\n' "$digest" | cmp -s - "$archive_dir/photon-linux-amd64.sha256"; then
  printf 'Linux amd64 release archive failed SHA256 verification.\n' >&2
  exit 1
fi
export PHOTON_ARCH_SHA256=${digest%% *}

mkdir -p "$2"
output=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

bird_dir="$work/bird2-photon"
photon_dir="$work/photon-bin"
mkdir -p "$bird_dir" "$photon_dir"
cp "$repo/contrib/packaging/arch/bird2-photon/PKGBUILD" "$bird_dir/"
cp "$repo/patches/bird2-babel-hysteresis.patch" "$bird_dir/"
cp "$repo/contrib/packaging/arch/photon-bin/PKGBUILD" "$photon_dir/"
cp "$archive_dir/$archive" "$photon_dir/"

cd "$bird_dir"
makepkg --clean --noconfirm
makepkg --allsource --noconfirm
bird_package=$(makepkg --packagelist)

cd "$photon_dir"
# This recipe just repacks the already-built binaries. Its runtime dependencies
# are resolved by pacman together with the local bird2-photon package.
makepkg --clean --nodeps --noconfirm
photon_package=$(makepkg --packagelist)

install -m644 "$bird_package" "$output/bird2-photon-arch-x86_64.pkg.tar.zst"
install -m644 "$photon_package" "$output/photon-bin-arch-x86_64.pkg.tar.zst"
install -m644 "$bird_dir"/*.src.tar.gz "$output/bird2-photon-arch-source.tar.gz"
cd "$output"
sha256sum bird2-photon-arch-x86_64.pkg.tar.zst photon-bin-arch-x86_64.pkg.tar.zst \
  > photon-arch-x86_64.sha256
sha256sum bird2-photon-arch-source.tar.gz > bird2-photon-arch-source.sha256
