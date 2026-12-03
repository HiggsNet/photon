# Photon Android 七层代理与 Gossip 目录设计

调研草案 · 2026-12-03

Android 首版按纯七层客户端设计。手机持有设备代理身份，按需从公网获取签名代理目录，再用 Photon Proxy v2 建立应用层连接。常在线节点负责 Gossip、IPsec、Mesh、Babel 和路由发布。首版以**无业务时 Photon 控制面零主动发包**为验收目标。

## 代理路径与客户端边界

手机的首跳使用公网 `h24` 或 `h26`。一个公网 Exit 就能完成首版直连。多跳场景中，手机可以拨公网 Relay，后续 `h2p`、`h2l4` 或 `h2l6` 由对应 Relay 使用自己的 Mesh 或直连 IPsec 链路。以 `less@h26,child/truenas@h2p` 为例，手机只拨 Less 的公网 IPv6，Less 再经 Mesh 连接 Child 的 `truenas` Exit。首跳从签名目录读取地址、当前和过渡端口及 TLS 公钥 pin。`source: ipsec` 在公网绑定中可引用服务端签名的地址公告，手机用普通 TCP 拨号。 [Proxy v2 路径与记录](photon-proxy-v2.md) · [公网地址选择](../internal/photonproxy/v2_chain.go)

从现有 Proxy v2 提取独立的客户端入口，复用路由管理、路径签名、TLS pin 验证、HTTP/2 连接复用及 TCP/UDP 转发。现有 Windows 嵌入入口要求目录、发布器和直连 IPsec 回调。Android 只接入目录读取、设备签名和公网拨号，并限制首跳类型。现有路径验证会检查每一跳的 endpoint 和 TLS 记录，因此目录应包含所选路径的完整验证依赖。 [嵌入接口](../internal/photonproxy/embedded.go#L17) · [路径验证](../internal/photonproxy/v2_chain.go)

## 设备身份与撤销

设备生成独立代理签名密钥并在应用私有存储中保护私钥。授权端核准设备 Zone 和公钥，由具备该 Zone 写权限的常在线发布端维护 `services/proxy/v2/identity`，先通过 Gossip 将该记录分发到试点 Relay 和 Exit。Relay 和 Exit 沿用 Proxy v2 的身份、路径签名、重放检查和 ACL，设备授权限于代理用途。 [身份记录与线路格式](photon-proxy-v2.md#wire-format) · [服务端验签和准入](../internal/photonproxy/v2_chain.go)

当前 Proxy v2 客户端启动时仍发布身份，默认租约为 24 小时。`bf01dafd` 起，停机撤回发布的 Relay 和 Exit 端点，客户端身份保留到租约到期，同一密钥重启时可复用。Android 把身份续租交给常在线端，设备熄屏、应用退出或长时间离线都无需承担续租。授权端撤销设备后，在线 Relay 和 Exit 收到更新即重新评估相关流，实际时延取决于 Gossip 传播和服务端目录刷新。手机已知的撤销、租约和密钥期限也在本地执行。 [现有退出及恢复行为](photon-proxy-v2.md#daemon-and-local-state) · [流有效期检查](../internal/photonproxy/v2_chain.go)

## 目录更新与省电调度

现有原生 Gossip 用全局 `catalog_root` 判断状态是否一致。摘要不同会拉取分页目录，并按差异拉完整 Zone 快照。带不同摘要的 PING 还可能让对端启动反向同步。调研基线 `2ba11243` 的 Windows 客户端每分钟调度一次合格 Gossip peer 的同步，每两秒在进程内检查一次本地 Proxy 目录。两处调度分别影响公网同步频率和本地工作量。 [Gossip 状态机](../pkg/core/gossip/session.go#L327) · [PING 响应](../pkg/core/host/gossip_inbound.go#L58) · [Windows 调度](../internal/photonwindows/mesh_gossip.go#L20)

1. **从公网 bootstrap 条件拉取。** 常在线节点从同一已提交的 VerifiedState 修订投影所需设备身份、路径记录、授权链和撤销。公网 HTTPS 入口须在首次建立 Proxy 路径前可达。客户端固定 Photon 信任根，验证目录内的原始签名记录。首版支持「未变」和「完整小目录」，用 Proxy 范围的内容摘要作为 `ETag`。普通路由等无关变更维持同一摘要，确实用于解析候选路径的地址记录随目录更新。根据实测传输开销再增加增量。 [现有状态投影](../pkg/core/state/read_projection.go#L38) · [Proxy v2 目录验签](../internal/photonproxy/directory_view.go#L90)
2. **给目录单独设置有效期。** `ETag` 仅标识内容。由明确授权的目录发布端提供绑定目录摘要、范围、版本和期限的可认证新鲜度证明。发布端仅在上游状态仍满足新鲜度要求时签发新证明。客户端持久化已接受的目录和版本，拒绝回退，并在验签成功后原子替换缓存。目录可用时限取新鲜度证明、授权、TLS 和记录租约的最早截止时间，已知撤销按生效时间执行。目录到期且刷新失败时，阻止新建 Photon 流。 [现有目录截止时间](../internal/photonproxy/directory.go) · [Zone 授权链校验](../pkg/crypto/sign.go#L37)
3. **合并目录请求和真实业务。** 首次使用、有效期临近、换网后的首笔业务，以及可恢复的首跳失败时合并并发刷新。有效缓存可直接用于拨号。空闲期间停掉周期目录检查和出口探测。数据面按需复用 HTTP/2，检查 TCP keepalive 和空闲连接回收策略。当前默认公网拨号使用 Go 默认 TCP keepalive，在系统支持时默认 15 秒。Android Doze 会推迟后台网络和定时任务，目录恢复放在下一次实际用到代理时。 [公网拨号](../internal/photonproxy/v2_chain.go) · [HTTP/2 连接池](../internal/photonproxy/tunnel.go#L57) · [Android Doze](https://developer.android.com/training/monitoring-device-state/doze-standby) · [Android 网络与耗电](https://developer.android.com/develop/connectivity/network-ops/network-access-optimization)

若后续需要手机直接使用原生 Gossip UDP/TCP，可加入明确的只读拉取角色和 Proxy 范围的 catalog。单轮结束即关闭 socket，服务端对该角色只应答请求，停止反向拉取和后续主动同步。先解决目录范围和会话方向，再调整更新频率。 [原生 Gossip 设计](new/gossip.md)

## 实现顺序与验收

1. **跑通应用内直连。** 用一个手机身份和一个公网 Exit 验证目录启动、HTTPS 请求和 UDP 转发。应用内接入允许首版保持零 Photon TUN。验证目录失效、身份撤销、TLS pin 和端口轮换，以及隔夜恢复和 Wi‑Fi / 蜂窝切换。
2. **接入 Relay 和透明代理。** 验证公网首跳加服务端 Mesh 的多跳路径。需要代理其他 App 时，接入 Android FlClash/Mihomo 的 `VpnService`，共享同一个本地 VPN 入口，把 Photon 公网 socket 用 `protect()` 排除出 TUN 路由以防回环。 [Android VPN 指南](https://developer.android.com/develop/connectivity/vpn)
3. **量化功耗。** 在同一台真机对比关闭 Photon、应用内代理、FlClash 接管三组。分别在 Wi‑Fi 和蜂窝下观察熄屏待机、Doze、轻度业务和换网。记录控制包与独立传输次数、无线电活跃时间或耗电量，以及恢复后首笔请求延迟。 [Android Power Profiler](https://developer.android.com/studio/profile/power-profiler)

调研基线 `2ba11243` 已交叉编译现有 `photon-proxy` CLI 到 `android/arm64`，本机路径签名、目录有效期和 Relay/Exit 端口轮换测试已通过。Android 嵌入、公网首跳和功耗以真机验收为准。
