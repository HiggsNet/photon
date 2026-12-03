# GossipDriver 源码导读

基准版本为 `d322a180`，入口是 [pkg/core/host/gossip_driver.go](../../pkg/core/host/gossip_driver.go)。下面按 Go package outline 的方式组织。每节先列实际类型和字段，再按 receiver 展开方法。小写方法名对应包内实现。工作区源码继续修改时，可用 `git show d322a180:<路径>` 对照同一版本。

## 阅读顺序

| 想看什么 | 从哪里读 |
| --- | --- |
| Driver 拥有哪些对象 | [包和对象树](#1-包和对象树) |
| 一条消息进来以后走哪 | [GossipDriver](#2-hostgossipdriver) |
| 同步状态什么时候改变 | [Engine 和 SyncSession](#3-gossipengine-和-syncsession) |
| UDP、TCP 和 PeerID 怎么组织 | [Transport](#4-hosttransport) |
| TCP 目录页和 Zone 快照怎么拉 | [ObjectPullDriver](#5-hostobjectpulldriver) |
| UDP fallback 怎么发包、补片 | [ChunkTransferDriver](#6-hostchunktransferdriver) |
| 超时、发现、存储、诊断 | [Scheduler](#7-hostscheduler) · [Store 和 Discovery](#8-storediscovery-与-checkpoint) · [可观测性](#9-配置与可观测性) |
| 按一条完整路径读 | [调用顺序](#10-调用顺序) · [测试入口](#11-从测试对照代码) |

## 1. 包和对象树

| 包 | 职责 |
| --- | --- |
| `pkg/core/host` | 持有传输、工作队列、分片和定时器，负责把协议动作接到运行时。 |
| `pkg/core/gossip` | 定义报文、编解码、`Engine`、`SyncSession`、UDP 报文处理和分片缓存。 |
| `pkg/core/state` | 持有已验证状态，提供目录、授权、快照读取和远端快照提交。 |
| `app/photon` / `internal/photonwindows` | 注入平台 socket、配置和 Store，消费 Driver 事件。 |

```text
宿主事件循环
└─ host.GossipDriver
   ├─ Gossip *gossip.Engine
   │  ├─ sessions[PeerID] → *gossip.SyncSession
   │  │  ├─ State / lastError
   │  │  ├─ localCatalogRoot / remoteCatalogRoot / lastCatalogCursor
   │  │  ├─ acceptedCatalogPages / supersededCatalogRoot
   │  │  ├─ catalogRefreshPending / catalogRefreshed
   │  │  ├─ estimatedRTT / pingSentAt / datagramBudget
   │  │  └─ pendingZones[ZonePath] → pendingZone{expectedRoot, stage}
   │  └─ pendingHints[PeerID] → bool
   ├─ transport host.Transport
   │  ├─ udp *gossip.UDPTransport → DatagramIO、ReplayWindow、PeerQuotas
   │  ├─ receiver / cancelUDP / udpWorkers → UDP 接收协程的生命周期
   │  ├─ tcp *tcpTransport → listener、TLS 身份、握手与响应并发限制
   │  ├─ short *tcpClient → 短 TCP 客户端、发现函数和出站配额
   │  └─ peers peerTable
   │     └─ peers[PeerID] → *transportPeer
   │        ├─ udp *gossip.UDPPeer → 准入、候选地址、观测路径、地址质量
   │        └─ tcp tcpPeerState
   │           ├─ addresses[地址] → 最近成功或失败时间
   │           └─ connections *tcpPeer → inbound / outbound *tcpSession
   │              └─ TLS 连接、发送队列、pending[请求 ID]、done
   ├─ objectPull *ObjectPullDriver
   │  ├─ transport → 引用上面的 Transport
   │  ├─ ctx / cancel / workers / jobs / completions
   │  ├─ rounds[PeerID] → *objectPullRound
   │  │  └─ session / ctx / cancel / running / catalog
   │  └─ source / catalog → 读取本地快照和构造目录页
   ├─ chunks *ChunkTransferDriver
   │  ├─ transport / scheduler / source → 引用共享能力
   │  ├─ assemblies *gossip.ChunkAssemblyStore → 接收组装
   │  ├─ sent *gossip.SentChunkCache → 已发送或待发的分片 payload
   │  └─ sends[TimerID] → *gossipChunkSend{sender, transferID, indexes, expires}
   ├─ scheduler *Scheduler
   │  └─ clock / timers 最小堆 / active[TimerID] / wake / done
   ├─ events / completions / internalEvents / internalReady
   ├─ gossipState GossipStateStore → 宿主注入的公共 state.Store
   ├─ gossipConfig GossipDriverConfig → PeerID、同步限制、Discovery、Log
   ├─ observedPathVerifier / revokedPeers → 入站路径验证缓存、撤销扫描记录
   └─ Observability / slowOperations / 丢包与限频计数
```

`PeerID` 表示通信对端，`ZonePath` 表示同步对象。例如从 A 拉 B 的快照，`transport.peers` 查 A 的连接，`Engine.sessions[A].pendingZones` 查 B 的同步阶段。

## 2. host.GossipDriver

### 构造、启动和查询

| 方法 | 职责 |
| --- | --- |
| `NewGossipDriver` | 建立 Engine、定时器、队列、分片 Driver 和可提供只读应答的 ObjectPullDriver。 |
| `BindUDP` | 接入 UDP 实现和共享 peer 表，允许启动前替换 UDP 实现。 |
| `StartUDP` | 启动 Transport 的接收协程，把每个接收成功的报文投递到 `events`。 |
| `StartTCP` | 接入 listener、dialer 和拉取器，按配置启动 TCP 接收及拉取 worker。 |
| `Stop` | 标记停止并清空内部待处理事件，然后关闭传输、拉取 worker、定时器和分片缓存。 |
| `Transport`、`GossipTCPPeers` | 提供共享传输入口及 TCP 路径状态查询。 |
| `GossipConfig`、`UpdateGossipBootstrap` | 返回配置副本，或替换平台刷新后的 bootstrap 地址。 |
| `AdmissionDiagnosis`、`AdmissionDiagnosisFromView` | 基于当前或调用者提供的公共状态视图诊断自动加入。 |

TCP 可配置成只应答或只出站。Linux 启动时尝试在 UDP 同一地址和数字端口上监听 TCP，监听启动失败时尝试配置仅出站的短连接拉取。Windows 注入自己的 socket adapter 并复用同一个 Driver。源码入口见 [Linux 启动](../../app/photon/daemon.go#L300)、[Linux TCP 配置](../../app/photon/daemon_gossip.go#L45)、[Windows 启动](../../internal/photonwindows/console.go#L146)。

### 发起同步、处理事件和执行动作

| 方法 | 职责 |
| --- | --- |
| `SyncGossipPeers` | 周期性筛选可同步的 peer，考虑撤销、退避和已有会话，并直接处理首个同步事件。 |
| `StartGossipSession` | 为指定 peer 建会话并入队首个同步事件，已有会话或旧任务仍在排空时留下提示。 |
| `RelayGossipUpdate` | 已验证状态发生变化后，按退避和 fanout 限制向邻居排队发送摘要探测。 |
| `HandleGossipHostEvent` | 消费一个宿主事件和随后的内部事件，累计提交变化，每次最多处理 16 步。 |
| `handleGossipHostStep` | 分派 UDP 报文、定时器和 TCP 完成结果，检查 peer 是否撤销。TCP 结果交给 `ObjectPullDriver` 核对归属。 |
| `handleGossipMessage` | 按 UDP 的 `Message.Type` 选择应答、分片处理或生成状态机事件。收到 UDP 分片时向会话确认是否在等待该 Zone。 |
| `handleGossipSessionEvent` | 从 Engine 取会话，将分片修复超时交给 `ChunkTransferDriver`。为其余事件准备本机 Catalog 和 checkpoint 数据，调用 `SyncSession.OnEvent`，再执行返回的动作并处理会话收尾。 |
| `GossipSessionEventFor` | 把宿主 `GossipEvent` 或 `TimerFired` 转成协议事件。定时器 generation 由 `Scheduler.Accept` 校验。 |
| `ExecuteGossipActions` | 按快照提交、出站发送、提交异步拉取、更新定时器、写 checkpoint 的顺序执行。 |
| `finishGossipSession`、`removeGossipSession` | 回收同步定时器、分片接收状态和拉取任务，移除已结束会话。 |
| `startDeferredGossipSession` | 等旧任务排空后消费保留的提示，创建后续同步。 |
| `dropRevokedGossipPeer` | 同时撤销传输路径、清分片和会话、取消任务并删除诊断记录。 |

`PlanGossipActions` 是包级函数。它按实际执行阶段整理动作，在单个阶段内保留原始顺序。快照批量提交出现整体错误时，`ExecuteGossipActions` 为相应快照生成失败事件并提前返回。出站发送失败会记日志，拉取入队失败则会生成 `ObjectPullResultEvent`。参见 [事件分派](../../pkg/core/host/gossip_event.go#L137)、[动作分组](../../pkg/core/host/gossip_actions.go)、[动作执行](../../pkg/core/host/gossip_executor.go#L45)。

### 队列和事件类型

| 字段 / 方法 | 职责 |
| --- | --- |
| `events`、`Events`、`PostGossip` | 可恢复的输入默认容量 64。UDP 收包满时计数，主动提交返回 `ErrGossipEventQueueFull`。 |
| `completions`、`Completions` | 定时器及已接收的拉取任务交回结果，生产者遇到满队列会等待容量或退出取消。 |
| `internalEvents`、`appendGossipInternal`、`takeGossipInternal` | 保存本轮处理产生的协议事件，例如快照提交结果。 |
| `internalReady`、`Continuations`、`wakeGossipInternal` | 批次用完后发一个唤醒信号，让宿主在下一个批次继续消费。 |
| `PendingEventCount` | 汇总外部输入、完成结果和待处理的内部事件数。 |
| `GossipPacketReceived` | 保存 UDP 解码后的 `Packet`，包含消息、源地址和字节数。 |
| `GossipEvent` | 保存 `SyncEvent`。TCP 任务还带 `pullRound`，目录任务另带 `tcpCatalog`。 |
| `TimerFired` | 保存 `TimerID`、generation 和 deadline。 |
| `gossipContinue` | 唤醒事件，内部工作的内容保存在 `internalEvents`。 |

内部事件待处理时 `Events()` 返回 nil，宿主仍可选中 `Completions()` 和 `Continuations()`。只有异步 I/O 正在进行时，外部输入继续开放。参见 [队列实现](../../pkg/core/host/gossip_queue.go)、[Linux 消费循环](../../app/photon/daemon.go#L495)、[Windows 消费循环](../../internal/photonwindows/mesh_gossip.go#L57)。

## 3. gossip.Engine 和 SyncSession

### Engine

`sessionsMu` 保护会话表成员的读写。宿主的单个事件消费者从 Engine 取会话并调用 `SyncSession.OnEvent`。`pendingHints` 由事件消费路径使用。

| 方法 | 职责 |
| --- | --- |
| `NewSession`、`SetSession`、`RemoveSession` | 创建、登记或移除 peer 对应的同步会话。 |
| `Session`、`SessionPeers`、`HasActiveSession` | 查询指定会话、当前会话键集合或活跃状态。 |
| `DeferHint`、`PendingHint`、`TakePendingHint` | 设置、查询或消费后续同步提示。 |

源码见 [engine.go](../../pkg/core/gossip/engine.go#L5)。

### SyncSession

`State` 是整个同步轮的状态。`pendingZones` 内每个 Zone 还有自己的 `stage`。一轮中可以同时有不同阶段的 Zone，因此可以从 `zoneWaitingTCP` 收到结果，为其中一个 Zone 发 UDP fallback，而其他 Zone 仍等待 TCP。

| 轮状态 | 含义 |
| --- | --- |
| `Idle` / `SummarySent` | 等待启动或等待目录摘要。 |
| `CatalogDiffing` | 接收目录分页，比对本机目录并积累待同步 Zone。 |
| `ObjectPulling` | 处理 TCP 拉取及快照应用。 |
| `ChunkFallback` | 存在待完成的 UDP 分片对象。 |
| `Completed` / `Failed` | 结束当前同步轮。 |

上表使用简短状态名，源码常量均以 `SyncSession` 开头。

| 方法 | 职责 |
| --- | --- |
| `OnEvent` | 将具体事件交给对应处理方法，输出 `[]SyncAction`。 |
| `onSyncTimer` | 初始化本轮字段，按已知摘要发 Ping 或直接比较目录，并安排整轮定时器。 |
| `onPongReceived`、`onCatalogSummaryReceived`、`handleCatalogSummary` | 处理对端摘要，必要时发出首次目录页请求。 |
| `onCatalogPageReceived` | 检查 root 与页游标，计算差异，处理下一页或进入 Zone 拉取。 |
| `pruneSatisfiedPending` | 移掉已经由本地提交满足且仍处于排队阶段的 Zone。 |
| `startPendingPulls` | 目录收全后只派发尚未解决的最浅层，最多占用两个 Zone 槽位，父级提交完成后才释放依赖。 |
| `onObjectPullResult` | 按 TCP 结果产生应用快照、UDP 分片 fallback 或失败。 |
| `onObjectChunk` | 收到完整 UDP 快照后生成应用动作并取消该 Zone 的分片超时。 |
| `snapshotApplyAction`、`onSnapshotApplied` | 携带目录期望 root 申请写入，并在收到 Store 结果后更新本轮进度。 |
| `refreshCatalog` | 目录或快照 root 漂移时，在满足排空条件后重读一轮目录，本轮最多刷新一次。 |
| `onCatalogPageTimeout`、`onRoundTimeout`、`Fail` | 在对应条件下结束本轮并记录错误。 |
| `Done`、`ExpectsUDPZone`、`PendingCount`、`InflightCount`、`EstimatedRTT`、`LastError` | 查询终态、Zone 进度、RTT 或最后失败原因。 |

主要出口动作是 `SendPingAction`、`SendFetchCatalogPageAction`、`StartObjectPullAction`、`SendChunkFallbackAction`、`ApplySnapshotAction`、`StartTimerAction` 和 `CancelTimerAction`。源码见 [事件和动作定义](../../pkg/core/gossip/session.go#L54)、[状态及事件分派](../../pkg/core/gossip/session.go#L203)、[Zone 分层提交](../../pkg/core/gossip/session.go#L450)。

## 4. host.Transport

`GossipDriver.transport` 是一个实际的 `host.Transport` 字段。`udp`、`tcp` 和 `short` 是它下属的三条实现入口，`peers` 则是共享的对端表。UDP 和 TCP 各自维护通信质量。

### Transport 和 peerTable

| Receiver | 方法 | 职责 |
| --- | --- | --- |
| `Transport` | `UDP`、`tcpForRead` | 返回对应的运行时实现。 |
| `Transport` | `bindUDPLocked`、`startUDP`、`receiveUDP` | 接入共享 peer 表，通过单个循环接收数据报，并调用宿主提供的报文回调。 |
| `Transport` | `refreshPeers`、`revokePeer` | 更新 UDP 地址簿和 TCP 发现，撤销时移除 UDP 状态并关闭 TCP 连接。 |
| `Transport` | `exchangeTCP` | 对目录使用支持它的长连接，对 Zone 优先尝试长连接并按返回结果使用短连接。 |
| `Transport` | `stop` | 取消实际接收的 UDP 循环，停止 TCP，并等待 UDP 协程退出。 |
| `peerTable` | `UDPPeer`、`UDPPeers`、`SetUDPPeer`、`clearUDP` | 读写共享 peer 记录上的 UDP 状态。 |
| `peerTable` | `tcpPeer`、`tcpPeers`、`setTCP` | 读写 peer 的 TCP 连接记录。 |
| `peerTable` | `orderTCPAddresses`、`recordTCPAddress` | 对 TCP 候选排序、过期旧质量记录、记录新成功或失败。 |
| `peerTable` | `ensure`、`prune` | 创建对应 PeerID 的槽位，或者在两种状态和地址历史都为空时回收。 |

源代码见 [Transport](../../pkg/core/host/gossip_transport.go)、[UDP 接入](../../pkg/core/host/datagram_receiver.go)、[共享 peer 表](../../pkg/core/host/gossip_transport_peer.go)、[TCP 交换](../../pkg/core/host/gossip_tcp_client.go)。

### gossip.UDPTransport 和 UDPPeer

`UDPTransport` 持有底层 `DatagramIO`、本地 `peerID`、报文大小上限、ReplayWindow、PeerQuotas、时钟和日志函数。绑定到宿主后，`UDPPeer` 通过 `UDPPeerTable` 保存在共享表里。

`UDPPeer` 里的 `known` 代表入站准入，`outbound` 和 `remembered` 代表出站候选，`recent` 和 `observed` 代表近期入站路径与经验证发布的短期路径。`addresses` 记录每个地址的成败、时间和退避，`sent` 记录最近发送地址和本轮 Ping 使用地址。

| 方法 | 职责 |
| --- | --- |
| `NewUDPTransport`、`BindPeerTable` | 初始化 UDP 实现，并在绑定时迁移已有的 peer 状态。 |
| `Receive`、`validatePeer` | 读一个包，按大小、格式、对端准入、配额和重放窗口检查，再更新近期路径。 |
| `Send`、`sendAddrsFor`、`sendToAddrs` | 找候选地址、参考路径健康排序并尝试发送。 |
| `SendTo` | 给指定地址回包，常用于回复当前入站请求。 |
| `AddKnownPeerID`、`AddPeer`、`SetPeers`、`KnownPeerIDs` | 管 bootstrap 和对端准入。 |
| `SetPeerAddrs`、`ReplaceDiscoveryAddrs`、`SetRememberedPeerAddr` | 更新候选地址及上次确认地址。 |
| `SetObservedPeerPaths`、`RemoveObservedPeerAddr`、`ObservedPeerAddrs` | 发布、清理和查询已验证入站路径。 |
| `RecordAddrSuccess`、`RecordAddrFailure`、`PeerAddrStates` | 按地址记录并公开 UDP 质量。 |
| `PeerAddr`、`LastSendAddr`、`LastPingAddr` | 查询首选地址、最近成功写出的地址、最后发 Ping 的地址。 |
| `MaxMessageBytes`、`ChunkSendBudget`、`LocalAddr`、`Close` | 提供报文预算、分片发送时间预算、本地地址及关闭能力。 |

UDP 写入成功只说明本机 socket 完成写入。收到包和状态机观察到探测超时是判断路径质量的其他依据。`validatePeer` 检查已知 PeerID，声明的地址是否能作为已验证路径由宿主结合 Store 判断。源码见 [UDPTransport](../../pkg/core/gossip/transport.go)。

### tcpTransport、tcpClient、tcpSession

| Receiver | 方法 | 职责 |
| --- | --- | --- |
| `tcpTransport` | `configurePersistentConnections`、`start`、`serve`、`stop` | 选择是否启用长连接并维护 TCP listener 的生命周期。 |
| `tcpTransport` | `secure`、`authorize` | 做 TLS 握手并用公共 Store 中的 Zone 授权核验证书公钥。 |
| `tcpTransport` | `connect`、`accept`、`run` | 建立或接收入站长流，安装到该 peer 的对应连接槽位。 |
| `tcpTransport` | `discoverPeers`、`discover`、`maintain`、`dialPeer` | 管理长连接候选、拨号、重连退避和空闲回收。 |
| `tcpTransport` | `exchangeLong`、`canPullCatalog` | 优先尝试出站长连接，再尝试入站长连接，并按协议能力过滤目录请求。 |
| `tcpTransport` | `refresh`、`revoke`、`peerStatus` | 响应已验证状态变化、关闭撤销连接并输出诊断。 |
| `tcpClient` | `exchangeShort`、`orderAddresses`、`recordAddress`、`allowQuota` | 解析和排序候选，按时间预算尝试短 TCP 并记录配额和地址质量。 |
| `tcpSession` | `exchange`、`run`、`write`、`close`、`failure` | 在一条连接上按请求 ID 关联响应、序列化写操作，并处理连接结束。 |

长连接的入站和出站槽位表示**连接最初建立的方向**，两个槽位都可用于请求对象。目录页要求协商出的 `ObjectPullCatalogALPN`。支持普通 `ObjectPullALPN` 的长连接仍可服务 Zone 请求。长连接维护和单次请求分别有自己的生命周期。源码见 [TCP 管理](../../pkg/core/host/gossip_tcp.go)、[TCP 会话](../../pkg/core/host/gossip_tcp_session.go)、[帧和 ALPN](../../pkg/core/gossip/objectpull_stream.go)。

## 5. host.ObjectPullDriver

### 类型与字段

| 类型 | 包含的内容 |
| --- | --- |
| `ObjectPullDriver` | 引用统一 Transport，持有运行 context、worker、`jobs`、完成队列、每 peer 的 round，以及只读应答依赖。 |
| `objectPullJob` | 持有 `StartObjectPullAction` 或目录请求，并引用所属 round。 |
| `objectPullRound` | 引用发起任务的 `SyncSession`，保存取消 context、在途数量和当前目录请求。 |
| `catalogPullRequest` | 保留原本可发 UDP 的目录请求和 TCP 尝试的截止时间。 |
| `GossipObjectPullCompletion` | 记录 PeerID、Zone、传输路径、地址、字节数、快照或错误，以及不可达分类。 |
| `TCPClientConfig` | 提供平台短连接 `Client`、发现函数、时钟和 quota 配置。 |

### 方法

| 方法 | 职责 |
| --- | --- |
| `NewObjectPullDriver` | 构建可用于直接短连接拉取的实例，在线启动时再接到宿主的共享 Transport。 |
| `start`、`stop` | 建立有界任务队列，启动 worker，或取消并等待这些 worker 退出。 |
| `submit`、`round`、`cancelRound` | 非阻塞接收任务、查询当前轮或取消轮内任务。 |
| `runWorker` | 执行目录或 Zone 任务，先释放 round 的在途计数，再把结果写入完成队列。 |
| `PullObject`、`pullObject` | 给指定 Zone 构造 TCP 请求、校验回应，再封装为宿主事件。 |
| `pullCatalog` | 请求目录页，成功时产生 `CatalogPageReceivedEvent`，某些传输故障返回 nil 供宿主重试 UDP。 |
| `serveRequest` | 从本机已提交数据构造目录页或快照响应，由 TCP 连接写回。 |
| `objectPullRound.begin`、`end`、`stop` | 在锁下协调任务开始、完成与取消，报告取消后是否排空。 |

默认有 4 个 worker，任务队列容量为 64。目录请求和 Zone 请求走同一个队列。队列满时提交失败，区分于已接收任务等待完成队列容量。

`ObjectPullDriver.acceptCompletion` 核对出站结果的 round、所属会话和目录请求。宿主把有效结果交给会话，或通过 UDP 重试目录页请求。已取消的 round 排空后，宿主尝试启动延后的会话。

入站举例中，A 向 B 请求 Zone C。B 的 TCP 接收请求，B 的 `ObjectPullDriver.serveRequest` 从 B 的 Store 读取 C，B 的 TCP 把响应写回。这次读请求和 B 自己发起的同步轮是两条路径。

源码见 [拉取 Driver](../../pkg/core/host/gossip_object_pull_driver.go)、[任务和 round](../../pkg/core/host/gossip_object_pull.go)、[目录请求](../../pkg/core/host/gossip_catalog_tcp.go)、[只读应答](../../pkg/core/host/gossip_responder.go#L76)、[短连接接收](../../pkg/core/host/gossip_object_pull_server.go)。

## 6. host.ChunkTransferDriver

### 类型与字段

| 类型或字段 | 包含的内容 |
| --- | --- |
| `transport`、`scheduler`、`source` | 引用共享传输、定时器接口和 Store 的只读快照接口。 |
| `assemblies → ChunkAssemblyStore` | 每次接收组装记录 peer、Zone、transfer ID、root/hash、分片、字节数、缺片和补片进度。 |
| `sent → SentChunkCache` | 按 peer 和 transfer ID 保存发送 payload、保留期限和重传状态。 |
| `sends[TimerID] → gossipChunkSend` | 保存发送器、传输 ID、待发编号和到期时间。 |

### 方法

| Receiver | 方法 | 职责 |
| --- | --- | --- |
| `ChunkTransferDriver` | `requestZone` | 执行状态机产出的 UDP `FetchZone` 请求。 |
| `ChunkTransferDriver` | `serveZone`、`buildSnapshotChunks` | 从本机 Store 读快照，按报文预算切片并存入发送缓存。 |
| `ChunkTransferDriver` | `queueSend`、`flushSend` | 合并待发编号，分批发包，缺 quota 时由定时器恢复发送。 |
| `ChunkTransferDriver` | `handleChunk`、`addChunk` | 加入接收片段，完成时取消补片定时器、解码和验证快照 root，并交回事件。 |
| `ChunkTransferDriver` | `scheduleRepair`、`repair` | 从接收缓存算补片时间，超时后按缺片编号发 NACK。 |
| `ChunkTransferDriver` | `handleNACK` | 从发送缓存取回被要求的分片并重新入队。 |
| `ChunkTransferDriver` | `cancelReceive`、`cancelPeer`、`stop` | 分别回收一轮接收状态、撤销对端两侧状态、或关闭整个分片 Driver。 |
| `ChunkAssemblyStore` | `Add`、`RepairDeadline`、`BuildRepairNACK`、`DropPeer`、`Close` | 管理接收组装及补片信息。 |
| `SentChunkCache` | `Put`、`Activate`、`Sent`、`Chunk`、`Repair`、`Drop`、`DropPeer`、`Close` | 管理待发和可重发的数据，进行容量、活跃传输和到期管理。 |

宿主按解码后的报文类型分派 `FetchZone`、`ObjectChunk`、`ObjectChunkNACK`。收到 `ObjectChunk` 时先检查该 peer 的 session 是否正在等对应 Zone。普通同步结束清接收侧，撤销 peer 时清两侧。

源码见 [报文分派](../../pkg/core/host/gossip_inbound.go#L16)、[分片接收](../../pkg/core/host/gossip_chunk.go)、[分批发送](../../pkg/core/host/gossip_chunk_send.go)、[发送应答](../../pkg/core/host/gossip_responder.go#L14)、[协议缓存](../../pkg/core/gossip/chunk.go)。

## 7. host.Scheduler

`Scheduler` 持有注入的 `Clock`、最小堆 `timers`、`active[TimerID]` 的有效 generation、序号和唤醒／停止信号。`TimerID` 由 `Namespace`、`Owner`、`Key` 组成。现在三个 namespace 共享一个 Scheduler。

| 方法 | 职责 |
| --- | --- |
| `Schedule` | 按 ID 新建或替换定时器，使旧 generation 失效。 |
| `Cancel`、`CancelOwner` | 取消指定定时器或指定 namespace 下某个 peer 的定时器。 |
| `run`、`takeDue` | 找到到期项，把 `TimerFired` 放入完成队列。 |
| `Accept` | 事件循环实际消费时确认 generation 有效，并消费该 generation。 |
| `Stop` | 停止计时循环。 |
| `GossipDriver.ApplyGossipTimerAction`、`CancelGossipTimers` | 把协议动作翻译成 Scheduler 方法。 |
| `GossipDriver.ResetScheduler` | 在确定性测试的调度场景中替换时钟和 Scheduler。 |

| Namespace | Key | 到期后 |
| --- | --- | --- |
| `gossip` | `round` / `catalog_page` | 生成同步轮或目录超时，交给状态机。 |
| `gossip` | `chunk:<ZonePath>` | 生成该 Zone 的分片超时结果。 |
| `gossip_chunk_repair` | transfer ID | 宿主检查 session 后交给 `chunks.repair`。 |
| `gossip_chunk_send` | transfer ID | 宿主直接叫 `chunks.flushSend` 继续发送。 |

源码见 [Scheduler](../../pkg/core/host/scheduler.go#L105)、[协议定时器转换](../../pkg/core/host/gossip_driver.go#L159)、[分片计时分派](../../pkg/core/host/gossip_event.go#L180)。

## 8. Store、Discovery 与 checkpoint

### GossipStateStore

`GossipStateStore` 是宿主注入的接口，Linux 传入公共 Store，Windows 从自己的状态容器取同一个公共 Store 类型。签名网络、Catalog 视图和 checkpoint 都通过该接口访问。

| 方法 | 职责 |
| --- | --- |
| `ReadView` | 读取已验证状态视图，如本地 TCP 身份初始化。 |
| `ReadDiscoveryRecords`、`ReadPeerAuthorization` | 取得发现记录或对端授权所需的投影，并携带已验证 revision。 |
| `IsZoneRevoked`、`ReadCatalog`、`PeerCheckpoints` | 分别查询撤销、目录投影和 peer 同步记录。 |
| `ReadZoneSnapshot` | 通过嵌入的 `gossip.ObjectPullSource` 读取已提交对象供 TCP / UDP 应答。 |
| `ApplyRemoteBatch` | 校验并应用远端快照，返回逐项结果和网络变更。 |
| `UpdatePeerCheckpoints`、`PruneRevokedPeerCheckpoints` | 更新同步与路径提示并清理已撤销 peer。 |

`GossipDriver.applyGossipSnapshots` 把状态机动作转成 Store 的批量输入。每项携带 `ExpectedRoot`、同步限制和 root 漂移时的重试标记。Store 返回的每项结果被翻译成 `SnapshotAppliedEvent`，状态机据此释放 Zone 槽位。源码见 [接口和快照动作](../../pkg/core/host/gossip_state.go#L20)、[Store 实现](../../pkg/core/state/store.go#L234)。

### Discovery 和 checkpoint

`GossipDiscoveryConfig` 保存 bootstrap 地址、配置的 bootstrap PeerID 及来源排序。`GossipDiscoveryInput` 汇总上述配置、安全投影、已验证 revision 与 peer checkpoint。`GossipDiscoveryPlan` 产出准入、撤销、地址、确认地址和观测路径更新。

| 方法 | 职责 |
| --- | --- |
| `RefreshGossipDiscovery` | 读发现输入并把计划用到共享 Transport。 |
| `GossipPeerDiscoveryInput`、`gossipDiscoveryInput` | 按指定 peer 或整网读取地址、授权及 checkpoint 投影。 |
| `PlanGossipDiscovery`、`ApplyGossipDiscoveryPlan` | 计算发现计划，并更新 UDP 地址簿。 |
| `GossipOutboundPeers`、`GossipBackoffRemaining`、`ShouldRelayGossipUpdate` | 计算出站同步候选和退避、relay 条件。 |
| `ResolveGossipObjectPullAddresses` | 从观测路径、bootstrap 和签名 endpoint 形成 TCP 候选。 |
| `acceptGossipInboundPath`、`recordGossipObservedPath`、`publishGossipObservedPath` | 验证入站路径、记录 checkpoint，并把获确认的候选发布到 Transport。 |
| `filterGossipCatalogPage` | 根据本机管理 Zone 和 checkpoint 的拒绝信息过滤远端目录页。 |
| `commitGossipEventCheckpoint`、`recordGossipRelays` | 记录会话终态或已成功入队的 relay 提示。 |

`SyncGossipPeers` 同时检查随时间生效的撤销。在已验证网络尚未更新 transport 的短窗口内，入站事件也会再次检查撤销。源码见 [发现与计划](../../pkg/core/host/gossip_discovery.go)、[checkpoint](../../pkg/core/host/gossip_checkpoint.go)。

## 9. 配置与可观测性

| 对象或方法 | 职责 |
| --- | --- |
| `GossipDriverConfig` | 保存 PeerID、UDP 报文预算、Store 同步限制、发现配置和日志接口。 |
| `PeerObservabilityStore` | 按 PeerID 有界保存运行时诊断，包含同步、UDP、分片、TCP 拉取和应答信息。 |
| `Update`、`Snapshot`、`Snapshots`、`Delete` | 写入诊断、读取单个或全部诊断、移除 peer 诊断。 |
| `observeCatalogSummary`、`observeCatalogPage`、`observeCatalogReject` | 记录目录摘要、分页和拒绝情况。 |
| `observeSyncHint`、`observeActivePull`、`observeSyncAttempt` | 记录开始或抑制原因、会话状态和同步尝试。 |
| `observeChunkFallback`、`observeChunkRepair`、`observeObjectPullAttempt`、`observeObjectPullResult` | 记录分片与对象拉取路径及结果。 |
| `LogSlowOperation`、`recordGossipDatagramDrop`、`logGossipPacketFailure` | 记录慢操作、输入丢包和报文错误，并限制重复日志。 |

诊断数据用于运行时查询。签名状态、checkpoint 与 runtime 诊断各自有自己的数据结构。源码见 [诊断 Store](../../pkg/core/observability/peer_store.go#L78)、[Gossip 指标](../../pkg/core/host/gossip_observability.go)、[慢操作](../../pkg/core/host/gossip_timing.go)。

## 10. 调用顺序

### 10.1 从 UDP 摘要进入 Catalog 同步

```text
宿主 → SyncGossipPeers / StartGossipSession
    → Engine.NewSession → SyncSession.OnEvent(SyncTimerEvent)
    → SendPingAction → ExecuteGossipActions → UDP.Send
对端 UDP.Receive → events → handleGossipMessage → respondGossipPing
    → 用自己的目录摘要回 Pong
本端收到 Pong → PongReceivedEvent → SyncSession.handleCatalogSummary
    ├─ root 已相同 → Completed
    └─ 有目录差异 → CatalogDiffing
         → SendFetchCatalogPageAction + StartTimerAction
```

`Ping` 和 `Pong` 交换摘要，目录页是另一种报文或 TCP 请求。一个节点也能从对端 `Ping` 携带的摘要发起本地会话。若收到摘要时已有会话，宿主按当前会话状态投递相应事件。源码见 [Ping 应答](../../pkg/core/host/gossip_inbound.go#L76)、[摘要状态转换](../../pkg/core/gossip/session.go#L310)。

### 10.2 同一页 Catalog 可经 TCP 或 UDP

```text
ExecuteGossipActions → submitGossipTCPCatalog
  ├─ 有支持目录的长连接、还有预算、成功入队
  │    → ObjectPullDriver.pullCatalog → Transport.exchangeTCP
  │    ├─ 成功 → CatalogPageReceivedEvent
  │    ├─ 没有可用路径或尝试超时 → 结果回宿主 → 重发原 UDP 请求
  │    └─ 其他请求错误 → CatalogPageTimeoutEvent
  └─ 条件不满足 → 直接发 UDP FetchCatalogPage
       → 对端 respondGossipCatalogPage → UDP CatalogPage
       → CatalogPageReceivedEvent

CatalogPageReceivedEvent → SyncSession.onCatalogPageReceived
  ├─ 有 NextCursor → 取下一页
  └─ 收完目录 → 按层级发 StartObjectPullAction
```

TCP 尝试占用剩余目录页等待预算的一半。两条路径成功后都用同一种状态机事件。TCP 在途时收到的 UDP 目录页会被跳过。宿主先核对轮和页请求身份，再允许迟到的 TCP 结果改进度或触发 UDP。对端的 TCP 和 UDP 应答都通过 `buildGossipCatalogPage` 读取本地目录并按预算生成页。源码见 [目录 TCP 路径](../../pkg/core/host/gossip_catalog_tcp.go)、[TCP 回退检查](../../pkg/core/host/gossip_event.go#L206)、[UDP 目录页分发](../../pkg/core/host/gossip_inbound.go#L30)。

### 10.3 TCP 对象拉取和 Store 提交

```text
StartObjectPullAction → GossipDriver.submitGossipPullJob
  → ObjectPullDriver.submit → jobs
  → runWorker → PullObject → Transport.exchangeTCP
      ├─ 尝试可用长连接
      └─ 需要兼容路径时尝试短 TCP
  → ObjectPullResultEvent + 所属 round → completions
  → GossipDriver 检查当前 round / session
  → SyncSession.onObjectPullResult
      ├─ 成功 → ApplySnapshotAction
      ├─ 不可达 → SendChunkFallbackAction
      └─ 其他错误 → Failed

ApplySnapshotAction → GossipDriver.applyGossipSnapshots
  → Store.ApplyRemoteBatch → SnapshotAppliedEvent → internalEvents
  → SyncSession.onSnapshotApplied → 下一批 Zone 或结束
```

长短 TCP 只是一次拉取的连接选择。TCP 不可达后，`SyncSession` 另发 UDP 分片动作。完成 TCP 响应时进行了对象合法性检查，已验证网络的提交结果则由 Store 单独返回。源码见 [TCP 连接选择](../../pkg/core/host/gossip_tcp_client.go#L31)、[TCP 结果转换](../../pkg/core/gossip/session.go#L510)、[提交确认](../../pkg/core/gossip/session.go#L598)。

### 10.4 UDP 分片应答与修复

```text
A 状态机 → SendChunkFallbackAction → A.chunks.requestZone → UDP FetchZone
B Transport.receiveUDP → B.events → B.handleGossipMessage
  → B.chunks.serveZone → B Store 读快照
  → buildSnapshotChunks → queueSend → flushSend → UDP ObjectChunk
A Transport.receiveUDP → A.events → 查 ExpectsUDPZone
  → A.chunks.handleChunk → assemblies.Add
      ├─ 拼齐 → ObjectChunkEvent → A 状态机申请应用快照
      └─ 缺片 → scheduleRepair → TimerFired → repair → UDP NACK
B 收到 NACK → B.chunks.handleNACK → sent.Repair → queueSend → UDP 补发
```

B 可以处理 A 的 `FetchZone`，即使 B 没有一轮正在主动同步 A。分片的修复、发送节奏和整个 Zone 的回退超时分属不同定时器。源码见 [分片输入](../../pkg/core/host/gossip_inbound.go#L42)、[接收与修复](../../pkg/core/host/gossip_chunk.go#L53)、[发送缓存](../../pkg/core/host/gossip_chunk_send.go#L29)。

### 10.5 结束、撤销与异步边界

- 正常终态由 `finishGossipSession` 清理同步 timer 和接收侧分片，移除 Engine 的 session 并取消对应的拉取 round。已有连接继续可供后续轮使用。
- 撤销 peer 时，`dropRevokedGossipPeer` 同时清理传输、同步、收发分片、延后提示和诊断状态。
- 宿主事件循环调用 `SyncSession.OnEvent`。TCP 拉取 worker 写完成队列，TCP 服务端读本机应答数据，UDP 接收协程写输入队列，Scheduler 写计时结果。
- `Scheduler` 校验 timer generation，`ObjectPullDriver` 核对 TCP round 和目录请求，`SyncSession` 判断是否仍在等待该 Zone 的 UDP 分片。

源码见 [结束和撤销](../../pkg/core/host/gossip_event.go#L273)、[轮的回收](../../pkg/core/host/gossip_object_pull.go#L122)、[调度器 generation](../../pkg/core/host/scheduler.go#L182)。

## 11. 从测试对照代码

| 要核对的问题 | 测试入口 |
| --- | --- |
| UDP/TCP 是否共享 PeerID，UDP 替换是否保留 TCP | [TestTransportKeepsUDPAndTCPInOnePeer](../../pkg/core/host/gossip_transport_test.go#L108) |
| 输入队列满时，计时和已接受任务是否仍能交回结果 | [gossip_queue_test.go](../../pkg/core/host/gossip_queue_test.go) |
| 已经排队的旧定时器是否还能推进当前轮 | [scheduler_test.go](../../pkg/core/host/scheduler_test.go#L151) |
| 目录多页中的父子 Zone 是否按授权顺序提交 | [TestGossipColdCatalogAppliesAncestorsBeforeChildrenAcrossPages](../../pkg/core/host/gossip_cold_catalog_test.go#L38) |
| TCP 目录页回退是否只重试当前页 | [TestGossipTCPCatalogRetriesOnlyTheCurrentPageOverUDP](../../pkg/core/host/gossip_event_test.go#L531) |
| 缺片和 quota 压力下是否仍可继续发送 | [gossip_chunk_send_test.go](../../pkg/core/host/gossip_chunk_send_test.go) |
| 长 TCP 如何处理单向拨号、授权撤销和旧对端 | [daemon_gossip_tcp_test.go](../../app/photon/daemon_gossip_tcp_test.go) |
| Windows 共用 Driver 的同步及重启加载 | [gossip_convergence_test.go](../../internal/photonwindows/gossip_convergence_test.go) |
