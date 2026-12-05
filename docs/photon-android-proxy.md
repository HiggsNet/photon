# Photon Android 代理客户端实施设计

待实现 · 2026-12-04

Android 运行完整的原生 Gossip 客户端和 Photon Proxy v2 的七层客户端。Gossip 复用与 Windows 相同的 auto-join、签名状态、目录比对和双向对象交换，按手机的生命周期启动同步。业务流量经公网 Relay 或 Exit 转发，Mesh、IPsec、Babel 和路由发布由常在线节点负责。现有 Linux bootstrap 和其他节点沿用原生 Gossip 协议。

## Photon Go 库

在 Photon 主仓库增加可导入的客户端库，拟放在 `pkg/proxyclient`。库持有一份设备私有的持久状态，供 Gossip 和代理共用。FlClash 和命令行可以调用同一个库。以下为拟议接口。

| 接口 | 职责 |
| --- | --- |
| `JoinRequest`、`AdmissionStatus` | 生成加入请求，显示父 Zone 授权及本地采纳进度 |
| `Sync` | 运行一轮原生 Gossip，处理目录和 Zone 快照的双向请求，按需自动续期已发布的代理身份 |
| `PushIdentity` | 首次签发代理身份或手动重试发布，通知 bootstrap 拉取并确认已提交的记录 |
| `DialContext`、`ListenPacket` | 从已验签的状态选择路径，打开 Photon Proxy v2 的 TCP 流或 UDP 会话 |

`pkg/core/gossip` 已提供加入请求、准入判断和同步状态机。`pkg/core/host.GossipDriver` 负责 UDP、TCP、对象交换和已验证状态的提交。Windows 已经用这两层接自己的 socket 和事件循环。Android 复用共享实现，提供 UDP/TCP 拨号、引导 DNS、持久状态和同步生命周期。同步结束后关闭该轮 Gossip 的 socket 和 worker，已提交状态继续供代理使用。 [Windows 组装 Gossip](../internal/photonwindows/console.go#L142) · [共享准入判断](../pkg/core/gossip/admission.go#L62) · [共享 Gossip 传输](../pkg/core/host/gossip_transport.go#L11)

## Auto-join 与手动 Push

初始配置提供设备 Zone、信任根公钥和有序的公网 bootstrap 列表。手机生成 Gossip Zone 密钥与代理签名密钥，私钥保存在应用私有存储。手机生成加入请求，父 Zone 通过现有流程授权设备，bootstrap 同步到该委派后，手机通过现有 `+bootstrap` 会话拉取并采纳授权。采纳完成后进入常规双向 Gossip 会话。设备 Zone 的记录写权限限定在代理身份记录所需范围。 [加入请求](../pkg/core/gossip/join.go#L11) · [原生 auto-join 与 TCP 协议](new/gossip.md#持续-tcp-object-pull) · [记录写权限](../pkg/crypto/sign.go#L380)

首次手动 Push 和日常自动续租共用以下发布流程。

1. 手机在自己的 Zone 内签发并提交 `services/proxy/v2/identity`。该记录包含代理公钥和租约，由获授权的 Zone 密钥签名。首次发布、续期或换钥都走同一流程。重试优先使用已提交的同一记录。
2. 手机先主动拨到公网 bootstrap，建立普通的双向 `photon-gossip-object-pull/2+catalog` 会话，再发送携带新 `catalog_root` 的 UDP `PING`。bootstrap 看到摘要变化后启动反向同步。
3. 手机在同一条 TCP 会话上响应目录和 Zone 快照请求。bootstrap 对签名和委派验签、提交状态，再按现有 Gossip 流程通知邻居拉取。蜂窝 NAT 下也走手机向外建立的连接。
4. 手机在本轮读回 bootstrap 的设备 Zone 快照，核对 identity 记录的版本和内容，确认提交后关闭连接。收到 `PONG` 时显示 bootstrap 已响应。超时按退避重试同一记录。能否使用某个出口，仍以该 Relay 或 Exit 实际收到授权并接受业务连接为准。

这条链路沿用现有消息、记录类型和普通 TCP 会话。试点 bootstrap 须已启用支持 `+bootstrap` 和 `+catalog` 的 Gossip，公网 UDP/TCP 可达，并能够验证设备委派。过期、撤销和写权限由现有验签规则处理。 [PING 触发反向拉取](../pkg/core/host/gossip_inbound.go#L75) · [复用入站 TCP 会话](../pkg/core/host/gossip_tcp.go#L512) · [提交后传播](../pkg/core/host/gossip_event.go#L447)

Sync 和 Push 按配置顺序尝试 bootstrap，解析或交换失败时换下一可用地址或节点。一次 Push 只在本地提交一次签名记录，重试和切换节点沿用该记录。任一 bootstrap 读回确认后结束本轮，后续由已有 Gossip 转发。

客户端 identity 在熄屏、退出、换网和切换 bootstrap 时保留已签名的记录及其租约。Android 的租约为 48 小时，剩余不足 24 小时时，在同一轮 Sync 中用原代理密钥续期。若断网发生在本地签发之后，下一轮会重试同一条记录并等 bootstrap 确认。租约到期后暂停新流，恢复同步后可以用原密钥续租。显式撤销按现有 Gossip 授权规则处理。 [现有 Proxy v2 退出行为](photon-proxy-v2.md#daemon-and-local-state)

## 日常同步与省电

- **手动 Sync** 在 VPN 启动前也能执行，首次入网可以先同步授权和目录，再生成代理配置。**自动 Sync** 以两小时为默认检查间隔，在 VPN 活跃、亮屏且底层网络可用时运行。熄屏空闲期间顺延到下一次活跃，亮屏只检查是否到期。首次使用、换网后首笔流量或可恢复的首跳失败可以提前触发一次。并发触发共用同一轮，失败后退避。
- 手机同步现有全局 catalog 和发生变化的 Zone 快照，在本地从同一份已提交的 `VerifiedState` 生成代理目录。目录包含所选路径各跳的身份、授权链、端点、轮换端口和 TLS pin。无需额外公网目录服务。
- 两小时是刷新间隔。拨号时按签名授权、记录租约、TLS 有效期和已知撤销判断可用性。刷新失败时保留仍可用的缓存，相关记录到期后暂停建立新流。日常续租由 Sync 顺带执行。
- 同步结束后关闭本轮 UDP socket 和 TCP 会话。空闲期间停止 Gossip 重连、主动探测和周期性保活。已有业务连接按代理本身的生命周期管理，同时检查空闲 HTTP/2 连接回收和底层 TCP keepalive，避免连接池在熄屏空闲时持续唤醒网络。 [代理目录验签](../internal/photonproxy/directory_view.go#L90) · [HTTP/2 连接池](../internal/photonproxy/tunnel.go#L57) · [Android Doze](https://developer.android.com/training/monitoring-device-state/doze-standby)

## Proxy v2 与 FlClash

复用现有 Proxy v2 的路径签名、TLS pin 校验、HTTP/2 CONNECT 和 TrustTunnel UDP 封包。客户端入口从已提交的 Gossip 状态读取目录，对外提供支持关闭和读写截止时间的 TCP 流和 UDP 会话，TCP 还支持半关闭。每个 FlClash 出站可以指定不同路径，共享同一个设备身份、Gossip 运行时和目录。公网首跳限 `h24` 或 `h26`。以 `less@h26,child/truenas@h2p` 为例，手机拨 Less 的公网 IPv6，由 Less 继续经 Mesh 连接 Child 的 Exit。 [Proxy v2 线路格式](photon-proxy-v2.md#wire-format) · [现有嵌入入口](../internal/photonproxy/embedded.go#L17) · [现有拨号实现](../internal/photonproxy/v2_chain.go#L439)

FlClash 的 `VpnService` 建立 TUN 并将 fd 交给现有 Go 核心。Mihomo 按规则选中拟新增的 `type: photon` 出站后，通过 `DialContext` 和 `ListenPacketContext` 直接调用 Photon Go 库。Photon 随现有 `gomobile` 构建进入 `libclash.so`。独立的 Photon-FlClash 仓库维护这层适配和 Android 构建。业务流量在进程内交接，省掉本机 SOCKS5 和子进程。 [Photon-FlClash 仓库](https://github.com/HiggsNet/photon-flclash) · [FlClash 核心架构](https://github.com/concord-net/FlClash/blob/main/.agents/architecture.md#core-integration)

FlClash 把现有 `VpnService.protect()` 接入 Photon 的底层 socket 创建路径，覆盖 Gossip UDP、Gossip TCP、引导 DNS 和 Proxy v2 公网拨号。Photon 通过注入的拨号和解析接口使用这些受保护的 socket。VPN 启停或底层网络变化时，清理使用旧网络的连接。校验 `protect()` 失败和启动顺序，防止 Photon 的公网连接进入本机 TUN 回环。 [Android VPN 指南](https://developer.android.com/develop/connectivity/vpn)

## 开工顺序与验收

| 顺序 | 交付与验收 |
| --- | --- |
| 1. 共享 Gossip 客户端 | 在 Photon 中跑通冷启动、父 Zone 授权、auto-join、手动 Sync 和状态持久化。用现有 Linux bootstrap 验证摘要一致的短路、授权缺失或撤销，以及应用退出重启后继续使用已提交状态。 |
| 2. identity Push | 在公网 bootstrap 上用一台 Android 真机验证普通双向会话、UDP `PING` 提示、沿同一条 TCP 连接反向拉取和读回确认。分别测 Wi-Fi 与蜂窝 NAT，记录收到 `PONG` 和 bootstrap 提交的时间。 |
| 3. Proxy v2 客户端 | 用一个公网 Exit 确认身份传播完成并跑通真实 HTTPS 和 UDP，覆盖当前与过渡端口、TLS pin、租约到期、身份撤销和失败后合并刷新。再验证公网 Relay 加服务端 Mesh 的多跳路径。 |
| 4. FlClash APK 和功耗 | 通过 `type: photon` 接管真实 App 的 TCP 与 UDP，核对规则匹配、DNS 和无 TUN 回环。分别测 Wi-Fi、蜂窝、隔夜熄屏、Doze 与换网，记录同步次数、Gossip 流量、空闲唤醒和恢复首笔请求延迟。 |

历史调研在 `2ba11243` 上已把现有 `photon-proxy` CLI 交叉编译到 `android/arm64`，并通过本机的路径签名、目录有效期和端口轮换测试。上表是本方案的实现和验收任务。
