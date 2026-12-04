# Photon 的 BIRD 补丁包

同一份 [Babel 补丁](../../patches/bird2-babel-hysteresis.patch) 支持以下 BIRD 2 版本。

| 环境 | BIRD 版本 | 软件包 |
| --- | --- | --- |
| NixOS 26.05 当前锁定依赖 | 2.19.3 | `bird2-photon` |
| Photon flake 当前锁定依赖 | 2.20.0 | `bird2-photon` |
| Ubuntu 24.04 LTS（Noble） | 2.14 | `bird2-photon-ubuntu-24.04-<arch>.deb` |
| Ubuntu 26.04 LTS（Resolute） | 2.18 | `bird2-photon-ubuntu-26.04-<arch>.deb` |
| Arch Linux x86_64 | 2.20.1 | `bird2-photon-arch-x86_64.pkg.tar.zst` |

## NixOS

当 `inputs.photon.inputs.nixpkgs.follows = "nixpkgs"` 时，下面的设置使用系统配置
锁定的 `pkgs.bird2` 及其原有构建选项，仅为 Photon 服务选择补丁包。

```nix
services.photon.birdPackage =
  inputs.photon.packages.${pkgs.stdenv.hostPlatform.system}.bird2-photon;
```

如果主机显式设置了 `services.photon.runtimePackages`，在列表中用同一个包替换
`pkgs.bird2`。独立运行的 `services.bird` 仍由 `services.bird.package` 管理。

## Ubuntu

[软件包流水线](../../.github/workflows/bird-ubuntu.yml) 为两版 Ubuntu 分别构建
`amd64` 和 `arm64` `.deb`。从 `bird2-photon-vN` 的 GitHub Release 下载匹配系统版本
和架构的安装包、对应源码及 SHA256 校验文件。更早的包仍可在对应的 Photon Release 下载。

发布时先更新 [`bird2-revision`](../../contrib/packaging/bird2-revision)，再从该提交创建并推送
匹配的 `bird2-photon-vN` 标签。Debian 包版本为 `<Ubuntu 源包版本>+photonN`。
同一 Ubuntu 源包上的补丁或打包改动需递增 `N`，采用更新的 Ubuntu 源包时也需创建新的发布标签。

```sh
sha256sum -c ./bird2-photon-ubuntu-24.04-amd64.sha256
sudo apt install ./bird2-photon-ubuntu-24.04-amd64.deb
bird --version
```

补丁包沿用 Ubuntu 的 `bird2` 包名、配置路径和维护脚本。升级时，包管理器
可能重启独立的 `bird.service`。Ubuntu 发布更新的 `bird2` 后，APT 可能选用
更新的原版包。同一系统上保留新版补丁时，应基于更新后的 Ubuntu 源码重建。

在对应的 Ubuntu 版本上启用 `bird2` 所在的 `deb-src` 源，然后可本地构建。

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends build-essential fakeroot
sudo apt-get build-dep -y --arch-only --no-install-recommends bird2
bash contrib/packaging/build-bird2-ubuntu.sh ./dist
```

## Arch Linux

Photon 的 Linux Release 同时提供 `photon-bin`、`bird2-photon` 的 pacman 包和
SHA256 文件。BIRD 对应的源码、补丁和 PKGBUILD 位于 `bird2-photon-arch-source.tar.gz`。
安装入口见 [README](../../README.md#arch-linux-x86_64)。

`bird2-photon` 在 `/usr/lib/photon/bird/` 提供 `bird` 和 `birdc`，Photon 的
systemd unit 将这个目录放在 `PATH` 首位。宿主仍可独立安装和运行官方 `bird`。
检查托管实例时用 `/usr/lib/photon/bird/birdc -s <control_socket> show status`。
从 shell 手动运行 `photon daemon` 时，可用 `PATH=/usr/lib/photon/bird:$PATH photon daemon`
选择同一套 BIRD。

在 Arch x86_64 上本地打包时，安装 `base-devel`、`libssh`、`ncurses` 和
`readline`，把 Linux amd64 tarball 和 `photon-linux-amd64.sha256` 放在同一目录，
再以普通用户运行以下命令。

```sh
bash contrib/packaging/build-arch.sh ./dist/photon-vX.Y.Z-linux-amd64.tar.gz ./arch-dist
```

上游升级时更新 `bird2-photon/PKGBUILD` 的 `pkgver` 和源码 SHA256。同一上游版本
修改补丁时更新补丁 SHA256。补丁改动或 Arch 依赖 ABI 变化需要重建时，递增
`pkgrel`，以便 `update.sh` 安装新包。

## 启用配置

补丁版默认使用 `etx loss scale 128` 和 `hysteresis margin 24`。需要覆盖时，
在对应的 `routing.instances[]` 设置 `etx_loss_scale` 或 `hysteresis_margin`。
原版 BIRD 继续使用省略这两个字段的配置。参数含义见 [配置说明](config.md)。

`managed` 模式默认会在 Photon 重启后接管原来的 BIRD 进程。换包时，在维护窗口
先停 Photon 服务，再用 `birdc -s <control_socket> down` 停掉各实例的原托管 BIRD，
最后启动 Photon。这样新进程才会加载补丁包。`external` 模式由外部服务管理器重启
对应的 BIRD 实例。
