#!/bin/sh

set -eu

repo="${PHOTON_GITHUB_REPOSITORY:-HiggsNet/photon}"
version="${PHOTON_VERSION:-latest}"
install_dir="${PHOTON_INSTALL_DIR:-/usr/local/bin}"
service_dir="${PHOTON_SYSTEMD_DIR:-/etc/systemd/system}"
component=bundle
update_only=false
install_service=true
enable_service=false
install_admin=false
skip_dependency_check=${PHOTON_SKIP_DEPENDENCY_CHECK:-false}
use_tarball=false
arch_packages=false

usage() {
	cat <<'EOF'
Install Photon from a GitHub Release.

Usage: install.sh [--component NAME] [--version VERSION] [--install-dir DIR] [--admin] [--no-service] [--enable-service] [--skip-dependency-check] [--tarball] [--update]

Options:
  --version VERSION   Release tag to install (default: latest)
  --component NAME    bundle (default), photon, photon-services or photon-proxy
                      photon installs the daemon without replacing photon-services
                      photon-services and photon-proxy require an explicit version
  --install-dir DIR   Binary destination (default: /usr/local/bin)
  --admin             Also install the photon-admin command, configuration,
                      and photon-admin.service
  --no-service        Skip systemd unit installation and proxy config creation
  --enable-service    Enable installed Photon services (does not start them)
  --skip-dependency-check
                      Skip host runtime dependency checks (for control-plane-only
                      or externally managed deployments)
  --tarball           Use the generic Linux archive on Arch Linux
  --update            Do nothing when the installed version is current; an
                      existing photon-admin installation is updated automatically
  -h, --help          Show this help

Environment:
  PHOTON_GITHUB_REPOSITORY  GitHub owner/repository (default: HiggsNet/photon)
  PHOTON_VERSION            Same as --version
  PHOTON_INSTALL_DIR        Same as --install-dir
  PHOTON_SYSTEMD_DIR        systemd unit directory (default: /etc/systemd/system)
  PHOTON_PROXY_CONFIG_DIR   Proxy config directory (default: /etc/photon)
  PHOTON_SKIP_DEPENDENCY_CHECK
                           Set to true to skip runtime dependency checks
EOF
}

check_runtime_dependencies() {
	missing=
	for dependency in ip ping bird birdc nft iptables ip6tables ipset swanctl; do
		if ! command -v "$dependency" >/dev/null 2>&1; then
			if [ -n "$missing" ]; then
				missing="${missing}, ${dependency}"
			else
				missing=$dependency
			fi
		fi
	done
	if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && ! systemctl cat strongswan.service >/dev/null 2>&1; then
		if [ -n "$missing" ]; then
			missing="${missing}, strongswan.service"
		else
			missing=strongswan.service
		fi
	fi

	if [ -n "$missing" ]; then
		cat >&2 <<EOF
error: missing Photon runtime dependencies: ${missing}

A full data-plane installation needs:
  iproute2: ip
  iputils: ping
  BIRD 2.14+: bird, birdc
  nftables: nft
  iptables fallback: iptables, ip6tables, ipset
  StrongSwan: swanctl and strongswan.service (with charon/VICI running when IPsec is enabled)

Ubuntu 24.04+ example:
  apt install bird2 charon-systemd iproute2 ipset iptables iputils-ping nftables strongswan-swanctl

On Ubuntu, charon-systemd provides the strongswan.service unit and the VICI-
enabled charon daemon used by swanctl. Installing strongswan-swanctl alone only
provides the client command.

Other distributions must provide BIRD 2.14 or newer; for example, Debian
Bookworm's stock BIRD 2.0.12 package is too old for the supported baseline.

Install the missing dependencies and retry. For a control-plane-only or
externally managed deployment, pass --skip-dependency-check explicitly.
EOF
		return 1
	fi

	bird_version_raw=$(bird --version 2>&1 | sed -n '1p')
	bird_version=$(printf '%s\n' "$bird_version_raw" | sed -n 's/^.*BIRD version \([0-9][0-9.]*\).*$/\1/p')
	bird_major=$(printf '%s\n' "$bird_version" | cut -d. -f1)
	bird_minor=$(printf '%s\n' "$bird_version" | cut -d. -f2)
	if [ -z "$bird_major" ] || [ -z "$bird_minor" ] || ! { [ "$bird_major" -gt 2 ] || { [ "$bird_major" -eq 2 ] && [ "$bird_minor" -ge 14 ]; }; } 2>/dev/null; then
		cat >&2 <<EOF
error: unsupported BIRD version: ${bird_version_raw:-unknown}

Photon native data-plane installations require BIRD 2.14 or newer.
Ubuntu 24.04 and newer provide a compatible bird2 package. For a
control-plane-only or externally managed deployment, pass
--skip-dependency-check explicitly.
EOF
		return 1
	fi

	echo "Runtime dependency check passed (BIRD ${bird_version})"
}

download_archive() {
	echo "Downloading ${package} ${version} for ${os}/${arch}..."
	curl -fL --retry 3 -o "${tmp_dir}/${archive}" "${base_url}/${archive}"
	curl -fL --retry 3 -o "${tmp_dir}/${checksum}" "${base_url}/${checksum}"
	(
		cd "$tmp_dir"
		sha256sum -c "$checksum"
	)
	tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
}

prepare_install_dir() {
	if [ ! -e "$install_dir" ] && [ -w "$(dirname "$install_dir")" ]; then
		mkdir -p "$install_dir"
	fi
	if [ -d "$install_dir" ] && [ -w "$install_dir" ]; then
		install_sudo=false
	elif command -v sudo >/dev/null 2>&1; then
		sudo install -d "$install_dir"
		install_sudo=true
	else
		echo "error: ${install_dir} is not writable; rerun as root or set PHOTON_INSTALL_DIR" >&2
		return 1
	fi
}

install_binary() {
	if [ "$install_sudo" = true ]; then
		sudo install -m 0755 "$1" "${install_dir}/$2"
	else
		install -m 0755 "$1" "${install_dir}/$2"
	fi
}

install_systemd_units() {
	if [ ! -e "$service_dir" ] && [ -w "$(dirname "$service_dir")" ]; then
		mkdir -p "$service_dir"
	fi
	if [ -d "$service_dir" ] && [ -w "$service_dir" ]; then
		install -m 0644 -t "$service_dir" "$@"
	elif command -v sudo >/dev/null 2>&1; then
		sudo install -d "$service_dir"
		sudo install -m 0644 -t "$service_dir" "$@"
	else
		echo "error: ${service_dir} is not writable; rerun as root or use --no-service" >&2
		return 1
	fi

	if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		run_systemctl daemon-reload
		if [ "$enable_service" = true ]; then
			for unit do
				run_systemctl enable "${unit##*/}"
			done
		fi
	fi
}

run_systemctl() {
	if [ "$(id -u)" -eq 0 ]; then
		systemctl "$@"
	else
		sudo systemctl "$@"
	fi
}

get_proxy_asset() {
	if [ -f "${tmp_dir}/${archive_dir}/${1##*/}" ]; then
		cp "${tmp_dir}/${archive_dir}/${1##*/}" "$2"
	elif [ -f "${installer_dir}/$1" ]; then
		cp "${installer_dir}/$1" "$2"
	else
		installer_ref="${PHOTON_INSTALLER_REF:-master}"
		curl -fL --retry 3 -o "$2" "https://raw.githubusercontent.com/${repo}/${installer_ref}/contrib/$1"
	fi
}

systemd_path_replacement() {
	# Escape the path for a quoted systemd argument and then for sed.
	printf '%s\n' "$1" | sed 's/[\\"]/\\&/g; s/%/%%/g; s/[\\&|]/\\&/g'
}

install_proxy_service() {
	installer_dir=$(dirname -- "$0")
	proxy_config_dir="${PHOTON_PROXY_CONFIG_DIR:-/etc/photon}"
	case "$proxy_config_dir" in
		/*) ;;
		*) proxy_config_dir="${PWD}/${proxy_config_dir}" ;;
	esac
	proxy_config="${proxy_config_dir}/proxy.yaml"
	case "$install_dir" in
		/*) ;;
		*) install_dir="${PWD}/${install_dir}" ;;
	esac
	get_proxy_asset systemd/photon-proxy.service "${tmp_dir}/photon-proxy.service.source"
	get_proxy_asset photon-proxy.example.yaml "${tmp_dir}/proxy.yaml"
	proxy_binary_arg=$(systemd_path_replacement "${install_dir}/photon-proxy")
	proxy_config_arg=$(systemd_path_replacement "$proxy_config")
	sed "s|^ExecStart=.*|ExecStart=\":${proxy_binary_arg}\" run -config \"${proxy_config_arg}\"|" \
		"${tmp_dir}/photon-proxy.service.source" > "${tmp_dir}/photon-proxy.service"

	set --
	if [ "$(id -u)" -ne 0 ] && [ ! -w "$proxy_config_dir" ] \
		&& { [ -e "$proxy_config_dir" ] || [ ! -w "$(dirname "$proxy_config_dir")" ]; }; then
		if ! command -v sudo >/dev/null 2>&1; then
			echo "error: cannot prepare ${proxy_config}; rerun as root or use --no-service" >&2
			return 1
		fi
		set -- sudo
	fi
	"$@" sh -eu -c '
		[ -d "$1" ] || install -d -m 0700 "$1"
		if [ ! -e "$2" ] && [ ! -L "$2" ]; then
			umask 077
			set -C
			cat > "$2"
		fi
	' sh "$proxy_config_dir" "$proxy_config" < "${tmp_dir}/proxy.yaml"

	install_systemd_units "${tmp_dir}/photon-proxy.service"
	echo "Installed ${service_dir}/photon-proxy.service (not started)"
	echo "Proxy configuration: ${proxy_config}"
}

prepare_admin_config() {
	admin_config_dir="/etc/photon/admin"
	admin_config="${admin_config_dir}/config.yaml"
	admin_config_tmp="${tmp_dir}/admin-config.yaml"
	cat > "$admin_config_tmp" <<EOF
# Photon admin instance. Keep its identity, gossip/observer ports, and data-plane
# resources distinct from the node instance in /etc/photon/config.yaml.
data_dir: ${admin_config_dir}
state_path: ${admin_config_dir}/photon.db
gossip:
  listen_addr: "[::]:33435"
EOF
	if [ "$(id -u)" -eq 0 ]; then
		install -d -m 0700 /etc/photon "$admin_config_dir"
		if [ ! -e "$admin_config" ] && [ ! -L "$admin_config" ]; then
			install -m 0600 "$admin_config_tmp" "$admin_config"
		fi
	elif command -v sudo >/dev/null 2>&1; then
		sudo install -d -m 0700 /etc/photon "$admin_config_dir"
		# The admin directory is root-owned 0700. The invoking non-root user
		# cannot stat files below it, so an unprivileged [ -e ] reports false
		# even when config.yaml exists and would overwrite operator settings on
		# every update. Perform the existence check in the same privilege domain
		# as the eventual install. Preserve symlinks as existing entries too.
		if ! sudo test -e "$admin_config" && ! sudo test -L "$admin_config"; then
			sudo install -m 0600 "$admin_config_tmp" "$admin_config"
		fi
	else
		echo "error: cannot prepare ${admin_config_dir}; rerun as root" >&2
		return 1
	fi
}

install_arch_packages() {
	if ! command -v pacman >/dev/null 2>&1; then
		echo 'error: pacman is required on Arch Linux' >&2
		return 1
	fi
	if [ "$arch" != amd64 ]; then
		echo 'error: Arch packages require x86_64. Use --tarball for a generic Linux release.' >&2
		return 1
	fi
	if ! pacman -Q photon-bin >/dev/null 2>&1; then
		for legacy in /usr/local/bin/photon /usr/local/bin/photon-services /usr/local/bin/photon-admin \
			/etc/systemd/system/photon.service /etc/systemd/system/photon-admin.service; do
			if [ -e "$legacy" ] || [ -L "$legacy" ]; then
				echo "error: legacy Photon installation at ${legacy}. Use --tarball to update it, or move its binaries and units aside before migrating to pacman." >&2
				return 1
			fi
		done
	fi

	bird_asset=bird2-photon-arch-x86_64.pkg.tar.zst
	photon_asset=photon-bin-arch-x86_64.pkg.tar.zst
	checksum=photon-arch-x86_64.sha256
	for asset in "$bird_asset" "$photon_asset" "$checksum"; do
		curl -fL --retry 3 -o "${tmp_dir}/${asset}" "${base_url}/${asset}"
	done
	if ! arch_digest=$(cd "$tmp_dir" && sha256sum "$bird_asset" "$photon_asset") ||
		[ "$arch_digest" != "$(cat "${tmp_dir}/${checksum}")" ]; then
		echo 'error: Arch package SHA256 verification failed' >&2
		return 1
	fi

	set -- pacman -U
	if [ "$update_only" = true ]; then
		set -- "$@" --needed
	fi
	# The script itself can be streaming on stdin. Pacman must not read it
	# when asking for confirmation.
	pacman_input=/dev/tty
	if ! ( : < "$pacman_input" ) 2>/dev/null; then
		set -- "$@" --noconfirm
		pacman_input=/dev/null
	fi
	set -- "$@" -- "${tmp_dir}/${bird_asset}" "${tmp_dir}/${photon_asset}"
	if [ "$(id -u)" -ne 0 ]; then
		if ! command -v sudo >/dev/null 2>&1; then
			echo 'error: rerun as root or install sudo to run pacman' >&2
			return 1
		fi
		set -- sudo "$@"
	fi
	"$@" < "$pacman_input"
	if [ "$install_admin" = true ]; then
		prepare_admin_config
	fi
	if [ "$enable_service" = true ]; then
		set -- systemctl enable photon.service
		if [ "$install_admin" = true ]; then
			set -- "$@" photon-admin.service
		fi
		if [ "$(id -u)" -ne 0 ]; then
			set -- sudo "$@"
		fi
		"$@"
	fi
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--version)
			[ "$#" -ge 2 ] || { echo "error: --version needs a value" >&2; exit 2; }
			version=$2
			shift 2
			;;
		--install-dir)
			[ "$#" -ge 2 ] || { echo "error: --install-dir needs a value" >&2; exit 2; }
			install_dir=$2
			shift 2
			;;
		--component)
			[ "$#" -ge 2 ] || { echo "error: --component needs a value" >&2; exit 2; }
			component=$2
			shift 2
			;;
		--admin)
			install_admin=true
			shift
			;;
		--update)
			update_only=true
			shift
			;;
		--no-service)
			install_service=false
			shift
			;;
		--enable-service)
			enable_service=true
			shift
			;;
		--skip-dependency-check)
			skip_dependency_check=true
			shift
			;;
		--tarball)
			use_tarball=true
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "error: unknown argument: $1" >&2
			usage >&2
			exit 2
			;;
	esac
done

case "$component" in
	bundle|photon) package=photon ;;
	photon-services|photon-proxy)
		package=$component
		if [ "$install_admin" = true ]; then
			echo "error: --admin applies to the Photon daemon" >&2
			exit 2
		fi
		if [ "$package" = photon-services ] && [ "$enable_service" = true ]; then
			echo "error: --enable-service applies to photon and photon-proxy" >&2
			exit 2
		fi
		if [ "$version" = latest ]; then
			echo "error: ${component} requires an explicit --version" >&2
			exit 2
		fi
		prefix=${component#photon-}
		case "$version" in
			"$prefix"-v*) ;;
			v*) version="${prefix}-${version}" ;;
			*) version="${prefix}-v${version}" ;;
		esac
		if ! printf '%s\n' "$version" | grep -Eq "^${prefix}-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$"; then
			echo "error: expected a ${prefix}-vX.Y.Z release tag or its version number" >&2
			exit 2
		fi
		;;
	*) echo "error: unknown component: $component" >&2; exit 2 ;;
esac

# update.sh should preserve an existing dual-role installation even when the
# operator does not need to repeat --admin on every upgrade.
if [ "$package" = photon ] && [ "$update_only" = true ] && [ -x "${install_dir}/photon-admin" ]; then
	install_admin=true
fi

command -v curl >/dev/null 2>&1 || {
	echo "error: curl is required" >&2
	exit 1
}
command -v sha256sum >/dev/null 2>&1 || {
	echo "error: sha256sum is required" >&2
	exit 1
}

case "$(uname -s)" in
	Linux) os=linux ;;
	*) echo "error: only Linux releases are currently available" >&2; exit 1 ;;
esac

case "$(uname -m)" in
	x86_64|amd64) arch=amd64 ;;
	aarch64|arm64) arch=arm64 ;;
	*) echo "error: unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

if [ "$component" = bundle ] && [ "$use_tarball" = false ] && [ "$install_service" = true ] \
	&& [ "$skip_dependency_check" = false ] && [ "$install_dir" = /usr/local/bin ] \
	&& [ "$service_dir" = /etc/systemd/system ] && [ -r /etc/os-release ] \
	&& grep -Eq '^ID=(arch|"arch")$' /etc/os-release; then
	arch_packages=true
fi

if [ "$arch_packages" = false ] && { [ "$package" = photon ] || [ "$package" = photon-services ]; } \
	&& command -v pacman >/dev/null 2>&1 && pacman -Q photon-bin >/dev/null 2>&1 \
	&& { [ "$install_dir" = /usr/local/bin ] || [ "$install_dir" = /usr/bin ] \
		|| { [ "$package" = photon ] && [ "$install_service" = true ]; }; }; then
	echo 'error: Photon is managed by pacman. Update the bundle with update.sh, or use --install-dir and --no-service for a separate archive installation.' >&2
	exit 1
fi

if [ "$package" = photon ] && [ "$arch_packages" = false ]; then
	case "$skip_dependency_check" in
		true) ;;
		false) check_runtime_dependencies ;;
		*)
			echo "error: PHOTON_SKIP_DEPENDENCY_CHECK must be true or false" >&2
			exit 2
			;;
	esac
fi

if [ "$version" = latest ]; then
	latest_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest")
	version=${latest_url##*/}
	case "$version" in
		v[0-9]*) ;;
		*) echo "error: could not determine the latest Linux release tag" >&2; exit 1 ;;
	esac
fi

if [ "$package" = photon ]; then
	case "$version" in
		v*) ;;
		*) version="v${version}" ;;
	esac
	archive_version=$version
else
	archive_version=${version#*-}
fi

archive_dir="${package}-${archive_version}-${os}-${arch}"
archive="${archive_dir}.tar.gz"
checksum="${package}-${os}-${arch}.sha256"
base_url="https://github.com/${repo}/releases/download/${version}"
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM

if [ "$arch_packages" = true ]; then
	install_arch_packages
	exit 0
fi

if [ "$package" != photon ]; then
	download_archive
	binary="${tmp_dir}/${archive_dir}/${package}"
	[ -x "$binary" ] || { echo "error: release archive does not contain ${package}" >&2; exit 1; }
	if [ "$update_only" = true ] && [ -x "${install_dir}/${package}" ] && cmp -s "$binary" "${install_dir}/${package}"; then
		echo "${package} ${version} is already installed"
	else
		prepare_install_dir
		install_binary "$binary" "$package"
		echo "Installed ${package} ${version} to ${install_dir}"
	fi
	if [ "$package" = photon-proxy ] && [ "$install_service" = true ]; then
		install_proxy_service
	fi
	exit 0
fi

already_current=false
if [ "$update_only" = true ] && [ -x "${install_dir}/photon" ] \
	&& { [ "$component" = photon ] || [ -x "${install_dir}/photon-services" ]; } \
	&& { [ "$install_admin" = false ] || [ -x "${install_dir}/photon-admin" ]; }; then
	current=$("${install_dir}/photon" version 2>/dev/null | sed -n '1s/^photon //p')
	if [ "$current" = "$version" ]; then
		already_current=true
	fi
fi

if [ "$already_current" = false ]; then
	download_archive
	binary="${tmp_dir}/${archive_dir}/photon"
	services_binary="${tmp_dir}/${archive_dir}/photon-services"
	[ -x "$binary" ] || { echo "error: release archive does not contain photon" >&2; exit 1; }
	if [ "$component" = bundle ] && [ ! -x "$services_binary" ]; then
		echo "error: release archive does not contain photon-services" >&2
		exit 1
	fi
	if [ "$install_admin" = true ]; then
		archive_admin_wrapper="${tmp_dir}/${archive_dir}/photon-admin"
		admin_wrapper="${tmp_dir}/photon-admin"
		if [ -f "$archive_admin_wrapper" ]; then
			cp "$archive_admin_wrapper" "$admin_wrapper"
		elif ! curl -fsL --retry 3 -o "$admin_wrapper" \
			"https://raw.githubusercontent.com/${repo}/${version}/contrib/photon-admin"; then
			installer_ref="${PHOTON_INSTALLER_REF:-master}"
			curl -fL --retry 3 -o "$admin_wrapper" \
				"https://raw.githubusercontent.com/${repo}/${installer_ref}/contrib/photon-admin"
		fi
	fi

	prepare_install_dir
	install_binary "$binary" photon
	installed=photon
	if [ "$install_admin" = true ]; then
		install_binary "$admin_wrapper" photon-admin
		installed="${installed}, photon-admin"
	fi
	if [ "$component" = bundle ]; then
		install_binary "$services_binary" photon-services
		installed="${installed}, photon-services"
	fi
	echo "Installed ${installed} from ${version} to ${install_dir}"
	"${install_dir}/photon" version
else
	echo "photon ${version} is already installed"
fi

if [ "$install_admin" = true ]; then
	prepare_admin_config
fi

if [ "$install_service" = true ]; then
	service_source="${tmp_dir}/photon.service"
	archive_service="${tmp_dir}/${archive_dir}/photon.service"
	if [ -f "$archive_service" ]; then
		cp "$archive_service" "$service_source.source"
	elif ! curl -fsL --retry 3 -o "$service_source.source" \
		"https://raw.githubusercontent.com/${repo}/${version}/contrib/systemd/photon.service"; then
		installer_ref="${PHOTON_INSTALLER_REF:-master}"
		curl -fL --retry 3 -o "$service_source.source" \
			"https://raw.githubusercontent.com/${repo}/${installer_ref}/contrib/systemd/photon.service"
	fi
	sed \
		-e "s|^ExecStart=.*|ExecStart=${install_dir}/photon daemon|" \
		"$service_source.source" > "$service_source"
	if [ "$install_admin" = true ]; then
		admin_service_source="${tmp_dir}/photon-admin.service"
		archive_admin_service="${tmp_dir}/${archive_dir}/photon-admin.service"
		if [ -f "$archive_admin_service" ]; then
			cp "$archive_admin_service" "$admin_service_source.source"
		elif ! curl -fsL --retry 3 -o "$admin_service_source.source" \
			"https://raw.githubusercontent.com/${repo}/${version}/contrib/systemd/photon-admin.service"; then
			installer_ref="${PHOTON_INSTALLER_REF:-master}"
			curl -fL --retry 3 -o "$admin_service_source.source" \
				"https://raw.githubusercontent.com/${repo}/${installer_ref}/contrib/systemd/photon-admin.service"
		fi
		sed \
			-e "s|^ExecStart=.*|ExecStart=${install_dir}/photon-admin daemon|" \
			"$admin_service_source.source" > "$admin_service_source"
	fi

	if [ "$install_admin" = true ]; then
		install_systemd_units "$service_source" "$admin_service_source"
		echo "Installed ${service_dir}/photon.service and ${service_dir}/photon-admin.service (not started)"
		echo "Prepared ${admin_config}; edit and initialize it with photon-admin before starting photon-admin.service"
	else
		install_systemd_units "$service_source"
		echo "Installed ${service_dir}/photon.service (not started)"
	fi
fi
