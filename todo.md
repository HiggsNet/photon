# Photon Todo

本文件只保留当前可执行任务和仍未完成的产品计划。已完成阶段与历史实施细节见：

- [docs/roadmap-archive.md](docs/roadmap-archive.md)：Phase 0-9 与近期重构归档；
- [docs/app-photon-runtime-migration-report.md](docs/app-photon-runtime-migration-report.md)：`app/photon` 逐文件迁移状态；
- [docs/runtime-state-ownership.md](docs/runtime-state-ownership.md)：Runtime、Driver、State、Observation 和 BoltStore 的冻结边界；
- [docs/photon-windows/design.md](docs/photon-windows/design.md)：Photon Windows 产品和安全设计。

精确的已完成步骤由 Git 历史保存，不再把逐提交日志复制进 TODO。

## 当前架构边界

目标结构：

```text
Daemon
├── event loop / daemon scheduler
├── GossipDriver
├── State               current: pkg/core/state.Store
│   ├── VerifiedState
│   └── GossipCheckpoint
├── LinuxDriver/WindowsDriver
├── LinuxState/WindowsState
├── LinuxObservation/WindowsObservation
└── BoltStore                one process, one bbolt handle
```

固定约束：

- `Daemon` 是唯一产品生命周期和平台 mutation 编排者；Linux 当前由 `Daemon.Run` 承担。
- 以前的 `CommonRuntime` 就是当前 GossipDriver 的概念名，不是额外层；后续统一称 `GossipDriver`。
- `State` 不是 GossipStore：VerifiedState 是公共权威事实，GossipCheckpoint 才是 gossip 可丢失恢复提示。
- LinuxDriver/WindowsDriver 是具体平台实现，不预建统一 `PlatformDriver`、`PlatformCapabilities` 或成套 controller interface。
- LinuxState/WindowsState 只保存无法重建的本地 intent/secret 和非幂等操作最小 journal；当前实际系统状态进入纯内存 Observation。
- composition root 创建唯一 BoltStore；Store、Driver 和平台 codec 不自行按路径打开数据库。
- 不新增 `ClientRuntime`、Repository、aggregate snapshot 或只为迁移存在的转发 wrapper。

依赖方向固定为 `app -> host -> gossip -> state -> zone`；app 可以装配具体平台实现，但
`pkg/core/{host,gossip,state,zone}` 不得反向 import `app` 或 `internal/photonlinux/photonwindows`。

### 迁移执行护栏

以下约束与目标结构同等重要；TODO 条目描述的是要达到的结果，不是要求新增同名类型、接口或队列：

- **默认做减法**：迁移切片应删除旧 owner、旧路径和重复语义，生产代码的类型、队列、wrapper 与净行数默认持平或减少。只有新增真实产品能力，或现有结构无法表达且测试能证明的安全/生命周期约束，才允许净增加生产代码，并必须在该切片说明原因。
- **先证明消费者再抽象**：没有至少两个真实、同语义的生产消费者，不新增通用 interface、manager、event envelope、completion bus、Store 或跨平台 facade。Linux/Windows 名字相似不等于需要公共抽象。
- **迁移必须当场删除旧路**：移动或改名时直接切换全部调用方并删除旧定义、alias、forwarder、兼容入口和只为旧路径存在的测试 fixture；不以“后续再删”作为完成标准。
- **一个 owner 不等于一个 channel**：Daemon 是唯一平台 mutation writer，但可以直接 `select` 多个有明确语义的输入源；不得为了表面上的“统一入口”把已有 channel 再转发到新 channel。GossipDriver 仍只有一条协议 queue 和一份 Engine action ordering。
- **严格使用 completion 一词**：只有异步 `Observe/Plan/Apply` 产生、需要回到 Daemon 做 source-revision 校验和状态提交的 typed result 才叫 platform completion。VICI lifecycle 是 reconcile wakeup，health update 是可合并的 observation 通知，都不是持久状态 completion，不为它们创建通用包装。
- **审计可以零代码完成**：若调用图证明职责已经在正确 owner，记录证据并勾选即可；不得为了匹配 TODO 名词制造新层。已有直接调用能满足边界时，优先保留直接调用。
- **关闭只等待真实资源 owner**：`Run` 返回前必须取消并等待仍可能访问 Driver/Store 的子 goroutine；owner 关闭后不得再投递。纯 wakeup/展示通知可以安全丢弃，不要求为了“drain”创建持久化或通用队列。
- **安全路径不参与普通合并**：revocation、ACL/authorization withdrawal 等继续 fail closed，并按 deny-first 顺序在管理请求成功前生效；不得被普通 timer、health 或 lifecycle wakeup 延迟。
- **完成勾选必须有证据**：每批记录生产代码增删、删除的旧 owner/入口、调用图审计结果和测试范围。若迁移切片生产代码净增长，默认视为未收紧，必须重新审查。

## A. 当前主线：收口 Linux Daemon/State 边界

### A1. 纠正 Runtime 命名和职责

- [x] 将目标所有权、`CommonRuntime` 历史含义、State/Observation 持久化规则写入设计文档。
- [x] 将 `DaemonService` 直接改名并收敛为唯一顶层 `Daemon`，没有在外面增加 supervisor 或兼容 alias。
- [x] 删除 `SyncRuntime`：Daemon 直接持有 AppContext，clock/logger 使用真实 owner；gossip transport/config 随后继续归回 GossipDriver。
- [x] 将 `app/photon.Runtime` 改名为 `AppContext`，明确它只承载 CLI/config/state-path/clock，不再冒充产品 Runtime。
- [x] 进一步删除 `AppContext`：CLI/daemon 直接加载配置，`PHOTON_STATE` 在配置加载时生效；Daemon 持有时钟，离线操作和 control 显式接收时间/direct，持久层只接收配置。
- [x] 将 `pkg/core/host.Runtime` 直接改名为 `GossipDriver`，同步构造器、配置、错误、调用方和文档术语，不保留兼容 alias。
- [x] 将 `internal/photonlinux.Runtime` 直接改名为 `LinuxDriver`，同步构造器、options、Daemon owner 和测试，不增加跨平台公共接口或兼容 alias。

### A2. 收紧 GossipDriver

- [x] 调用图审计确认 GossipDriver 只拥有 gossip Engine、UDP/TCP transport、object-pull、session/chunk/address book、协议 timer 和 gossip observability；不再接收平台 timer/completion。
- [x] 删除 Daemon 保存的第二份 gossip transport 和测试专用 transport deps；transport/address book 只由当前 GossipDriver 持有。
- [x] 删除 `Daemon.GossipConfig`；协议 limits/discovery/peer identity 由 GossipDriver 持有可替换的 detached config，app 侧 endpoint/log/展示配置从 AppContext 按需派生，不增加 app 级 wrapper。
- [x] 删除由 `syncConfigFile` 缩减而来的 `gossipStartupConfig` 中间 DTO；composition root 从 AppConfig 与 verified identity 直接生成 detached GossipDriver/transport config，日志和本机 endpoint 发布策略直接读取 AppConfig。
- [x] IPsec/routing/firewall/health timer 已迁入 Daemon 自己的 scheduler/queue；健康完成直接由 Daemon event loop 消费，不再包装成 GossipDriver completion。
- [x] 审计平台异步路径：IPsec/routing/firewall 的 apply 与 typed state commit 当前在 Daemon 调用链同步完成；VICI lifecycle 只是 reconcile wakeup，health update 只是 observation 通知。没有遗留的 platform state completion，不新增 envelope/channel；安全 deny-first 保持原路径。
- [x] 调用图审计确认只有一个 gossip ingress/event queue 和一个 Engine action ordering 实现；Linux/Windows 只注入 transport/I/O capability，不复制协议 executor。
- [x] 收紧现有 shutdown/backpressure，未新增队列：GossipDriver 的外部投递在读锁内完成，Stop 取得写锁后拒绝新投递并等待自有 goroutine；Daemon 用同一子 context 取消并等待 VICI watcher 与 health worker 后才关闭 LinuxDriver，`Run` 返回后 composition root 才关闭 BoltStore。纯 lifecycle/health 通知无需 drain。

### A3. 将平台持久状态与 Observation 分开

- [x] 将仅含持久数据的 `internal/photonlinux.RuntimeState` 收缩并改名为 `LinuxState`；类型、clone、codec 和文件名不再使用 runtime，数据库 bucket 名仅为兼容旧数据保持不变。
- [x] `IdentityKeyPath` 已回到配置/应用上下文：current Linux state 不再保存或回填路径，启动时校验配置 key 与 VerifiedState 身份一致，旧 schema 路径迁移时丢弃。
- [x] 删除持久化 `Admission`：pending/adopted、reason/detail 和 join request 由 VerifiedState 即时推导，最近 bootstrap sync 从 GossipCheckpoint 推导；旧 schema 字段直接丢弃，不新增 owner、bucket 或 revision。
- [x] 审计 `IPsecTransportKey`、`IPsecPortRecord` 和 Endpoint ACL：保留无其他私钥来源的 transport key 与显式本机 ACL；删除可由 VerifiedState 本机签名 `ipsec/ports` record 完整恢复的 `IPsecPortRecord` 缓存。
- [x] 完全删除持久化 `LinkInstances`，不新增 `LinkJournal` / `IPsecTransitions` checkpoint；`IPsecTransportKey` 和 `EndpointACLs` 继续由 Linux state 持久化。
  - [x] 补全 StrongSwan loaded connection、SA 和配置 namespace 的全局 XFRM inventory；同一 namespace 的 link/address 只读取一次，第一阶段只 Observe、不自动删除。
  - [x] 从 VerifiedState current/previous generation、配置和确定性命名直接计算可保留 resource specs；恢复逻辑直接消费该纯函数结果，不新增 `AllowedRuntime`、journal、capability wrapper 或第二套 owner/token。
  - [x] 按保守策略恢复 restart rotation/takeover：reconcile 工作集启动时为空；current/previous 从 verified generation 加 connection/SA/XFRM 观察恢复，previous-only 保留旧链路并准备 current，takeover deadline 与 backoff 不从磁盘恢复。
  - [x] 本轮不把自动 orphan cleanup 接入普通 reconcile；全局 inventory 继续只 Observe，保留既有显式运维 cleanup，避免为非当前需求增加第二套清理路径。
  - [x] 将在线 link 数据放进无 DB/线程的 `LinuxObservation`；reconcile、health、routing/firewall、control/Observer 均读取该在线快照，`pkg/transport/ipsec.LinkInstance` 仅作为 daemon 内存工作对象。
  - [x] 停止持久化 IPsec observation：reconcile/cleanup 不再调用 runtime commit，current/legacy JSON 不再编码或恢复 `LinkInstances`、`IPsecReconcile`，旧字段解码时直接忽略。
  - [x] 删除 RuntimeState 中仅剩的 `json:"-"` 兼容投影槽；展示、health、routing/firewall、cleanup 与撤销规划显式接收 observation，测试也不再把 State 与在线观察拼成伪 runtime。
  - [x] 删除 `internal/state.LinkInstanceState` 及双向字段转换，在线调用链直接使用 `ipsec.LinkInstance`；reconcile summary 迁入 `LinuxObservation` 并删除无意义的 `Committed/Stale` 字段，XFRM 单代推导失败显式返回错误。
  - [x] 用 crash/restart 测试覆盖 create、rotation 各阶段、current-only、previous-only、loaded-no-SA、takeover、revoke/config removal 和 orphan cleanup；未被测试证明的恢复规则不标完成。
    - [x] 覆盖空 runtime create、current-only、previous-only、loaded-no-SA，以及 current+previous 双代存活；双代启动从真实 connection/SA/XFRM inventory 重建 previous active + current staged，并重新开始有界 retention/prepare deadline。
    - [x] 覆盖 rotation prepare/rollback 后 current loaded-no-SA 的有界重试、current 已建立但 previous cleanup 未完成的启动收口，以及 secondary takeover 从 SA initiator 观察恢复 fresh lease 且不恢复旧 backoff/deadline。
    - [x] 覆盖 revoke/config removal 后启动不从空 Observation 猜测 owner 或自动删除；显式 orphan cleanup 只终止/卸载未引用的 Photon connection，保留外部 connection，且不删除缺少完整 ownership proof 的 XFRM interface。
- [x] 删除持久化 `RoutingReconcile`；LastRun/LastError 进入无 DB 的 `LinuxObservation`，旧数据库字段迁移时直接丢弃，BIRD instance 仍按原边界单独审计。
- [x] 删除持久化 `FirewallReconcile`；backend、generation、policy hash、owned object count 和错误只进入 `LinuxObservation`，下一轮 apply 仍以系统 owned-object observation 为准；`EndpointACLs` 继续作为用户配置持久化。
- [x] 删除持久化 `BirdInstances`；路径、RouterID、owner 与 config hash 重新推导，status/exit/backoff 只进入 `LinuxObservation`，旧数据库字段直接丢弃。临时 `birdc` 结果已从 `BirdObservedState` 收敛命名为 `BirdObservation`。
- [x] 删除持久化 `PeerCleanups`：离线抑制直接由保留的 GossipCheckpoint 最后活动时间与 `cleanup_after` 推导，吊销抑制直接由 VerifiedState 推导；成功同步刷新 checkpoint 后自然恢复，不保留第二份 cleanup tombstone。
- [x] 收敛无独立线程/DB 的 `LinuxObservation` read model；IPsec、routing/BIRD 和 firewall 在线时更新，重启时清空并重建。
- [x] platform inspect/control/HTTP 只读在线 Observation；Daemon 离线时 platform source 返回 unavailable，不用 bbolt 上次 reconcile snapshot 冒充 live；status/peer lifecycle 的纯投影也不再要求 LinuxState 作为无关组合参数。
- [x] 内存错误使用 `error`/typed failure，展示时映射稳定 code/message；没有证明价值时不持久化 LastError。
  - [x] IPsec、routing 与 firewall 顶层 reconcile summary 使用 process-local `error`；canonical inspect、control 与 HTTP 只投影一个含稳定 code/message 的 `FailureView`，删除并行的顶层 `LastError` 字符串，不把 failure 写入 LinuxState。
  - [x] 收敛 IPsec link/takeover、BIRD instance 与 firewall instance 的状态机错误；删除 provider-neutral `LinkOutput.LastError`，保留独立 backoff/deadline/failure count 字段，不用 message 驱动行为。
  - [x] health probe 与 object-pull 在线 diagnostics 保留 process-local `error`，canonical health/ping/peer/sync inspect 统一投影 `FailureView`；持久化 `PeerFailure` 直接携带协议 code/message/time，不再绕经 legacy `LastError`。Contact quality 中生产从未赋值的错误字符串字段已直接删除，排序只使用计数/backoff；legacy decoder 的 `LastError` 只在单向迁移中读取。
  - [x] BIRD process exit 改存 `error`，service/BIRD dump/revocation inspect 改用现有 `FailureView`；删除无人消费且重复返回错误的 `FirewallApplyResult.Errors`。剩余 `Error string` 仅限 gossip wire/log event 与 control/HTTP response 等显式序列化边界。

### A4. 删除 DaemonStateStore

- [x] common Store 已由 GossipDriver 与 Daemon 直接使用；生产 aggregate Snapshot、重复 revision metadata、common mutation forwarding API 和单调用方 Bird GC/purge/peer-cleanup commit wrapper 已删除。
- [x] 删除从无生产写入者、Observer 永远只输出空对象的 `ReconcileProgress` 假状态；不为无效诊断新增 owner。
- [x] 删除误称同 revision 的 `readCommonAndRuntime()` aggregate read；调用方分别读取 common view 与 Linux state snapshot，不再为 common-only 查询 clone Linux state 或占用 `writeMu`。
- [x] 删除 `DaemonStateStore.Meta()` 及其中不可靠的 `Dirty` 副本；verified revision 直接读取 common owner，在线 reconcile 状态由各层 Observation 展示。
- [x] 建立唯一的具体 `app/photon.State`：内部封装唯一 StateDB、公共 `Common` 与 LinuxState 的锁/持久化；Daemon 只持有该 State，不再平铺数据库、LinuxState 和锁。
- [x] State 只提供 LinuxState 的 typed mutation；common mutation 直接进入其 `Common`，不恢复 aggregate snapshot、Meta/Dirty 或 forwarding API。
- [x] 将 protocol publish 与 Endpoint ACL 的真实 platform completion 串回 State；verified revision 与同一 bbolt 事务拒绝 stale completion，私有 transport key 在引用它的公共 record 发布前持久化。
- [x] 删除 `daemon_state_store.go` 和仅测试迁移 coordinator 的 fixture。
- [x] 删除 app 内 `linuxRuntimeState` alias，生产调用直接使用 `photonlinux.LinuxState`；不得再引入第二个 LinuxState DTO。
- [x] 旧 `stateFile/stateMeta` 只留启动单向 migration decoder；legacy DB 专用 dump 已删除；停止支持该 schema 时整组删除，不形成在线兼容层。

### A5. app/photon 与查询边界继续清理

- [x] 按窄切口下沉 `app/photon` 的 Linux 子系统配置与纯策略，本轮职责复核完成；实际 Daemon 读取 owner、revision guard、调用 Driver、发布 Observation 和 shutdown 顺序继续留在 app。
  - [x] firewall：YAML/effective config、forwarding policy 和 `FirewallPolicyInput` 组装已归 Linux firewall/routing owner；`reconcileFirewall` 保留 Daemon owner 读取、revision guard、Driver apply 与 Observation 发布，不新增 controller facade。
    - [x] YAML 解析与 managed 实例筛选已归 `internal/photonlinux/firewall_config.go`；解析直接生成 `firewall.FirewallInstanceSpec`，删除重复 `FirewallInstanceConfig` 和 `Spec()` 转换，配置集成测试留在 app。
    - [x] namespace YAML/有效配置和 forwarding policy 已归 `internal/photonlinux/routing_config.go`；firewall policy builder 直接消费 namespace 配置、routing 实例和现有 `LinkOutput`，删除 app builder 和无用 LinuxState 参数。
  - [x] routing/BIRD：把 netns/BIRD/upstream 配置、纯 spec/export/announce policy 归到 routing/Linux owner；已下沉的 BIRD、veth、upstream route 与 kernel route 执行不再反向搬回 app。
    - [x] namespace parser、forwarding policy 与 RoutingInstance/UpstreamConfig 有效类型已迁入 Linux owner，app 直接使用，无 alias。
    - [x] BIRD/upstream YAML、默认值与校验迁入现有 Linux owner，删除 app/routing_config.go；解析单测随 owner 迁移，app 保留总配置集成测试。
    - [x] 删除三个 app namespace helper；统一已解析 spec 的 runtime target，namespace 列举归 RoutingConfig，Router ID 直接使用显式标签或实例有效 NetNS，删除不可达 fallback。
    - [x] RoutingInstance 内含 BirdInstanceSpec、UpstreamConfig 内含 VethSpec，删除重复执行字段及逐字段转换；解析阶段保留已解析 namespace，reconcile/shutdown 按值补齐动态输入。
    - [x] routing 字段映射、默认值、shutdown/Babel 校验与 enabled/disabled 测试归 Linux 解析器；app 仅保留未知字段拒绝、namespace/data_dir 与 upstream 默认 namespace 装配测试。
    - [x] firewall/namespace 字段、默认值与校验测试归 Linux 解析器；app 保留跨配置联动和严格 YAML 边界，拒绝测试核对具体错误。
    - [x] 授权宣告查询和自动宣告 assignment 筛选归 pkg/routing；BIRD export 与上游路由/源地址选择归 internal/photonlinux，直接接收 forwarding policy，不依赖 appConfig。解析后发布/撤回、revision guard 与 Driver 顺序仍归 app。
    - [x] 自动宣告计划归 pkg/routing.AutoAnnounceChanges，直接返回新增/撤回前缀；删除 app plan 类型、changed 方法和无实际错误的返回链。Daemon 保留 intent 批量提交与通知，显式宣告所有权和旧全量模式语义不变。
    - [x] BIRD 动态 spec 与上游静态路由组装归 internal/photonlinux.BuildBirdInstanceSpec；直接从 link groups 选择 namespace 对应 overlays，删除 app 分组类型/map、builder 与单用途 upstream helper，纯构造测试随 owner 迁移。
    - [x] BIRD 轮换接口 metric 策略归 internal/photonlinux，直接消费现有 LinkOutput、IPsec LinkInstance 与 BIRD spec；namespace/overlay 匹配由策略与健康观察共用，删除 app 旧实现及单用途实例查找 helper。
    - [x] BIRD owner 构造与健康观测转换归 Linux owner；apply 测试改名并删除重复生成器断言，逐函数复核保留 Daemon 安全顺序。routing/netns 协议发布按未来 Router-ID 来源审计设计保留。
  - [x] IPsec：把 transport/address/port/overlay record 纯构造、reconcile 纯 helper 和安全 live projection 靠近 `pkg/transport/ipsec`、state publisher 或 inspect owner；app 保留私钥先落盘、公共 record 后发布以及完整 rotation/apply 顺序。
    - [x] 自动端口发布的 generation、interval、range 匹配与旧记录复用策略归 pkg/transport/ipsec.PlanPortPublication；删除 app 的四个纯 helper，保留 verified record 读取、私钥持久化及公共协议记录提交顺序。
    - [x] Profile 构造、声明地址族/path mode 汇总和保守 NAT hint 归 pkg/transport/ipsec；保留 IPv4 fallback 与未知入站可达性，不与 peer contact-family 策略混同。
    - [x] OverlayIntent 构造及未变化时间戳复用归 pkg/transport/ipsec；app 只传本 zone 已有记录并组装发布项，删除独立 lookup、内容比较与 path-key helper。
    - [x] 持久化 transport key 到公开协议记录的投影归 internal/photonlinux；去掉 base64 单用途包装与 publish runtime 转发比较，私钥生成/落盘/公共发布顺序不变。
    - [x] IPsec 地址声明的优先级、去重、gossip TTL/grace/source 转换和 listen fallback 归 internal/photonlinux.BuildIPsecAddressRecord；app 保留 verified endpoint 读取，不把 Gossip record 适配引入通用 IPsec 包。删除无消费者的端口解析返回值。
    - [x] desired/action/SA 安全投影归 Linux owner，reconcile 和在线诊断复用；Daemon 保留 summary、revision guard 和发布。合并 group 配置三次遍历、action 两次 group 查询及 rollback/cleanup 重复清理，删除撤销查询转发。
    - [x] 本机 DNS 地址漂移/入站空闲重连策略归 pkg/transport/ipsec，复用 DNSResolver；app 保留 resolver 生命周期、错误日志和 reconcile 顺序。原两项测试随迁移，删除重复 resolver fake，补充部分解析失败不重连检查。
    - [x] action 执行结果的失败退避、standby/takeover 和轮换状态更新归 ipsec.RecordActionResult；成功/失败共用实例选择，Daemon 保留 Driver 执行、错误处理与观测发布顺序。原状态机测试随实现迁移。
    - [x] gossip AddrQuality 到 IPsec contact 的按地址/端口代数匹配归 Linux 适配层；统一 PortBinding.DialPort，删除 app 重复端口 helper。原单点匹配测试替换为实际 quality map 验证，不重复保留。
    - [x] 删除 publishIPsecObservation 恒 nil 的 error 返回和四处不可达错误包装，合并 action/诊断地址失败处理；错误快照直接使用已 detached 的 ipsecSnapshot，去掉重复 clone，保留 revision guard。
    - [x] 密钥填充归 Linux 适配层，仅接收 NetworkState/持久化 transport key/desired；本地私钥逐 spec 复制，peer 公钥使用解码新缓冲区，删除二次复制。单用途 missing-XFRM 状态标记并回唯一调用处。
    - [x] 发布规划日志改为 publish_planned，删除仅为日志服务的完整密钥比较与重复记录遍历；zone 公钥提取并回唯一调用处，实际私钥持久化/公共提交语义不变。
    - [x] 合并 IPsec 状态机五处 staged 资源/重试字段清理及重复 cutover 等待分支；phase、失败退避和 transition time 仍由原场景决定，增强原回滚测试，无新增测试用例。
    - [x] overlay tunnel_address YAML 类型、地址族/地址池校验与端口宽限期检查归 internal/photonlinux；删除 Normalized 后重复的一小时默认值，迁移参数单测，保留 app YAML/兼容/跨配置集成测试。
    - [x] overlay YAML、namespace 引用、规则与时间参数解析归 internal/photonlinux；列表解码留在各自配置模块内部，时间解析直接使用标准库，删除 app 的 overlay 旧实现与四段重复时间处理，六项原有解析测试随 owner 迁移。
    - [x] IPsec 顶层 YAML、有效配置、driver 常量、默认值及参数校验归现有 internal/photonlinux/ipsec_config.go；app 直接使用，不留 alias。默认构造复用 Normalize，保留显式 false/zero；六项拒绝测试迁为下层表格测试。
    - [x] Driver 创建与显式离线清理装配归现有 LinuxDriver/cleanup owner，删除 app 两个 factory；保留 daemon 无 overlay 不连 VICI、离线清理必须连接的差异，合并重复 dry-run 构造。
    - [x] 动作执行后的诊断地址分配归 LinuxDriver.ApplyIPsecAction；删除 app 判断和独立地址转发入口，错误仍交 Daemon 记录退避和发布观测。平台测试随 owner 迁移，补齐接口失败/地址失败顺序回归。
    - [x] 同轮恢复按节点复用端口代数解析，删除新生成密钥的二次字节复制；保留发布计划密钥快照和私钥先落盘的提交顺序。
    - [x] 逐函数复核 app 剩余职责：快照/授权读取、DNS/health 生命周期、调度、动作顺序、日志、revision guard 与 Observation 发布保留，局部 group/record 适配不另建 owner。
  - [x] 联动复核 routing/firewall：启用实例筛选归 RoutingConfig，删除 app 两个 helper；firewall 每轮只转换一次链路视图、每实例只建立一次观测条目，删除重复分支和单用途 owner-scope helper。
  - [x] race 检查发现路由 coalescing 测试时钟与后台 scheduler 并发读写，复用已有加锁 fakeClock 修复；生产调度顺序不变。
  - [x] health：probe target/rotate role 组合属于 app health reconcile，raw ICMP、`setns` 和 exec fallback 属于 `internal/photonlinux/healthprobe`；当前边界无需为目录对称继续搬迁。
- [x] 删除本轮审计确认的测试专用生产入口和单用途测试接缝，不为此新增通用 interface/manager。
  - [x] 删除无生产调用方的 `Daemon.EnableEventLoopSync` 与 `Daemon.processPacketEvent`；测试直接使用 GossipDriver scheduler 与正式 Daemon gossip event 入口。
  - [x] 删除 `SyncTransportDeps`、默认 deps builder 和可全局替换的 `collectSyncLocalEndpoints`；transport config 直接读取 GossipDriver config，endpoint 测试通过显式 advertise 配置调用真实 collector。
- [x] 查询模型、重复 clone/DTO builder 与 online/offline source 边界已完成本轮收口：
  - [x] 删除 inspect 中 `PeerCheckpoint -> legacy PeerRuntimeState -> PeerDebugView` 的反向转换；debug view 直接读取 checkpoint 字段，`PeerRuntimeState` 不再进入 current inspect 路径。
  - [x] BIRD raw debug 的命令选择移入 `pkg/routing/bird`，neighbors/routes/entries、filter definition 解析、LinkOutput 接口上下文与 canonical dump enrichment 移入 `internal/inspect`；app 只负责在线执行、配置文件读取和传入 provider-neutral link outputs，测试跟随 owner 迁移。
  - [x] `debug routes` 与 `debug route` 共用同一个 canonical routes loader；在线只读 control view，离线只读 common owner，不重复维护两份 fallback builder。
  - [x] IPsec desired/SA/action/skip 只在 reconcile 边界做一次脱敏并保存为 canonical `*Observation`；inspect 直接 alias，删除第二套同字段 struct、逐字段 builder、app 批量 converter 与重复 SA copier，同时以测试锁定私钥/spec 指针不得进入 observation。
  - [x] health view 与 daemon 内的 `debug ping` 执行链直接共用安全的 `health.ProbeTarget`；删除 `inspect.HealthTarget`、正向 builder 和 CLI 反向地址 parser，JSON 保持 snake_case schema，零地址不再序列化为 Go 的 `invalid IP` 哨兵字符串。
  - [x] record/IPAM/route/service 在 control 或 direct 边界直接生成 `corestate.LocalIntent`；Daemon 单 writer 队列只保留一个 `common_mutation` 事件及 `dryRun`，删除四套事件 payload、`daemonRecordPut` 以及 app 侧重复的 reserved-record 校验表，路由立即刷新由 intent 类型判定。
  - [x] 删除 `internal/inspect/http` 中 routes/peers/status/zones/BIRD 的纯 type alias 或薄 response 壳；Observer 直接使用 canonical `internal/inspect` DTO，随后继续收口 links/health。
  - [x] Health canonical context 直接接收已脱敏的 `inspect.DesiredLink`；删除 `HealthDesiredContextInput` 与 app 逐字段 converter，并把 `Desired`/`PeerZone` 从 `any` 收紧为明确类型。
  - [x] Health canonical response 删除前端无人消费的原始 `ipsec.LinkInstance`；只保留页面和 CLI 使用的实例上下文字段，避免连同 owner token、内部错误和状态机字段一起暴露。
  - [x] Links 查询模型删除重复的 `raw LinkView` 与无人消费的 owner 对象；canonical inspect 只保留 CLI 实际展示的 owner manager，不再投影 owner token 等运行时校验字段。
  - [x] Health HTTP schema 删除剩余无约束 `any`；BIRD HTTP 直接复用 `inspect.BabelDebugView` 并删除 `BirdResponse`，runtime resource owner/token 不再进入响应。
  - [x] 删除 Observer 中仅转发一次的 `observerRuntime`、`desiredByInstanceID` 和 `inspectHealthInstances`；Health 唯一 join 点最终归入 `internal/inspect` 并直接建立短生命周期索引。
  - [x] Observer 页面删除旧 `last_error` 字段读取和 Health 裸 sample/嵌套 sample 双形态 fallback，统一消费 canonical `last_failure {code,message}` 与 `HealthLinkView.health`。
  - [x] Health canonical context 直接复用 secret-free `inspect.LinkInstance`；删除第二套 `HealthInstanceContextInput` 及其六字段投影。
  - [x] `debug ping` 的目标选择与探测执行移入 daemon，control 直接返回 canonical `inspect.PingDebugView`；删除 CLI 对 Linux health prober 的直接调用和中间 `ping_targets` 查询，并保留长探测的 context 取消语义。
  - [x] routes/peers/status/zones 的 canonical JSON schema 测试迁回 `internal/inspect`。
  - [x] 将 Links 顶层 summary 直接展开到 canonical `LinkInspection` 并补齐稳定 JSON tags；Health 在 `internal/inspect.BuildHealthView` 一次合并 target/sample/instance/desired，control、文本与 Observer 共用最终 `HealthView`。HTTP 只在 Observer 边界保留 datasource/series envelope，`internal/inspect/http` 已整组删除。
  - [x] `debug routing ip route` 改为 daemon-only 在线查询：CLI 只传 netns/family 并渲染单层 `inspect.KernelRouteDump`；netns 解析及 `ip`/`nsenter` 执行下沉 `internal/photonlinux`，删除 CLI 直连 Linux 命令和本地 runner。
- [x] CLI/control/HTTP 共用 canonical inspect DTO；在线 CLI 不从 HTTP DTO 反向转换，也不直接调用平台 Driver。显式 offline recovery/direct 仍按其职责临时创建 Driver。
- [x] verified/common 允许离线读；GossipCheckpoint 离线统一标记 `last-known`；platform Observation 只允许在线读，不从 bbolt 或 CLI Driver 冒充实时状态。
- [x] 审计旧 schema 的实际入口与删除范围：daemon/offline 统一经 openState/restoreState 在一个写事务中迁移；区分 aggregate 升级、partitioned cleanup 标记搬迁和 root authority 修复。删除只验证 fixture 的旧格式读写测试及专用 helper，移除无人消费的 IdentityKeyPath 字段；真实迁移测试继续输入该历史字段并验证丢弃。
- [x] 删除生产 stateFile 重复 aggregate 模型及双向字段中转，迁移直接消费 stateMeta/network；旧 peer 模型改为 app 私有 legacyPeerState。删除两处独立 peer 遍历前的排序，拒绝记录冲突选择所需排序保留。internal/state 中地址/拒绝记录 DTO 仍由在线 inspect 使用，不列入整组删除范围。
- [x] cleanup 迁移复用生命周期最后活动时间规则，旧标记不得覆盖更新的同步或观测；现有投影与数据库迁移测试验证保留活动、避免误抑制及重开后持久化。
- [ ] 冻结旧 aggregate schema 的直接升级截止版本；兼容期只保留单向 migration；到期删除 aggregate decoder、app 私有 legacyPeerState 与对应 fixtures/tests；保留在线 inspect 使用的地址/拒绝记录 DTO。partitioned cleanup 搬迁和 root authority 修复须分别核定，不能跟随 aggregate 截止整文件删除。
- [ ] CLI 壳稳定后再迁入 `internal/photoncli`，不为了减少 `app/photon` 文件数先搬目录。

本节每批迁移的完成条件继续遵守前述护栏：同步更新 runtime migration report，记录删除的旧 owner/入口和生产代码增删，执行相关单测、race（适用时）、Windows cross build、`make check` 与 `git diff --check`。这是持续验收规则，不作为一次性 checkbox。

2026-09-16 复核基线：HEAD `3603972c9806`，`app/photon` 有 72 个非测试 Go 文件、18451 行生产代码；核心 Runtime/State/Observation 迁移已闭环。本轮 fresh `make check`（含全量测试、Linux build、Windows amd64 cross build）与 `git diff --check` 通过，复核开始时工作树干净。

### A6. 配置生命周期

- [x] `config.yaml` 只在进程启动时读取，不监听、不轮询，也不提供运行时热重载；配置变更统一重启 daemon。
- [x] 删除不完整的 `reload` control/event/handler、专用测试及单用途 `GossipDriver.ReplaceGossipConfig`；避免只替换部分 Driver/manager 而遗漏 watcher、Observer、transport 等长期资源。
- [x] 保留 `routing_reload` 作为明确的运行态路由操作；它不重新读取 `config.yaml`。

## B. Photon Windows 当前主线

已完成的 F0a-F0e 公共状态/gossip 前置重构、Windows 配置 schema、交叉编译和 memory convergence 已归档。Windows 不复制 Linux `DaemonStateStore`、gossip executor 或平台 controller。

### B1. 冻结 v1 契约

- [x] 支持矩阵先固定 Windows 11 amd64；Windows 10、arm64 在首个 vertical slice 后按真实 CI/设备验证扩展。
- [x] 以 Linux 现网和 Ubuntu 5.9.13/Nix 6.0.7 双端隔离测试确定首版集合：IKE AES-CBC-128/SHA256/PRF-SHA256/P-256、Ed25519 认证、ESP AES-GCM-16-128；CHILD KE 支持 P-256 或 none，不强制旧网关使用 PFS，见 Windows design §1.2。候选由 StrongSwan 模拟，Windows 实现仍待 B3 验收。
- [x] v1 网络范围保持 outbound-only leaf、一个 active gateway、split tunnel；不做 transit、IKE responder、full tunnel、DNS/NRPT 或自动更新。2026-10-15 按用户要求增加本机 GUI/托盘，见 B5a。
- [x] 冻结 route-origin 验证：Babel route 安装前必须匹配 Photon verified authorization，撤销/授权收紧 fail closed。
- [x] 定义 revocation、network change、service stop 和 crash recovery SLO。

B1 契约见 [Windows 设计](docs/photon-windows/design.md) §1.1–1.2、§3.1、§5.1。范围与算法集合已依据 Linux 实测确定；不代表 Windows 互通。Windows 适配现有 Linux，不要求 Linux 先更换 profile。

### B2. Windows composition 与公共 gossip

- [x] 首次身份导入：`state import --config --bundle --key` 接受 Linux join bundle 和现有 Photon 密钥，复用公共 InstallIdentity；匹配配置 root pin/zone，拒绝额外网络内容和覆盖已有数据库。Windows 密钥生成、自动入网和刷新不在本入口范围内。
- [x] console 最小闭环：`run --console --config` 恢复现有 common DB，共用 GossipDriver 执行真实 UDP Gossip/TCP object-pull；取消后关闭 workers/socket，再关闭 State/BoltStore。Linux 与 Windows 11 amd64 VM 原生测试通过，覆盖同机 IPv4/IPv6 双节点收敛、落盘重启和启动失败清理；跨主机互通、进程 Ctrl+C 和网络切换仍待验收，见 [原生测试](docs/photon-windows/native-testing.md)。
- [x] 控制面 composition 创建一个 Daemon、一个 GossipDriver、一个 State 和一个 BoltStore；console 使用同一 Daemon。原条目中的 WindowsDriver 由 B4 的实际网络资源需求引入，SCM 包装由 B5 完成，不为凑类型提前造空组件。
- [x] 真实 Windows UDP/TCP adapter：bind/read/write/rebind/close 有界且可取消；同端口热重绑保留唯一 GossipDriver 的 receive/object-pull/protocol event ordering，失败清理并重试。原生 IP Helper 通知触发重绑；bootstrap DNS 异步刷新。
- [x] 从 verified records 生成当前待连接 gateway plan，校验 identity/key、address/port、overlay、撤销、有效期；公共 IPAM 授权生成保留真实 origin 的 split-range 路由授权事实。单 worker DNS 预算有界，generation/revision 丢弃旧完成，查询时按当前时间重验。
  - Selected 是待连接目标，不是 active SA；Routes 不是安装许可。B3 的真实 SA 身份绑定与 B4 的 Router ID/origin/逐 packet 授权 gate 仍保留为必须完成的任务。离线 `gateways` 不解析 DNS，在线 Daemon 解析 signed DNS。
- [x] identity 私钥保存在同一 common bbolt，沿用管理员本地安全模型；不增加本地加密/解密层。
- [x] WindowsState 按真实需求引入：当前唯一 secret 是 common identity，未新增对称平台 schema。B3/B4 出现 transport secret、资源 intent/journal 后再增加实际字段。
- [x] 完成真实 UDP 双节点 gossip、关闭重开和 state recovery 的 Windows 本机验收；B2 其余前置项仍须完成，才进入用户态 packet pipeline。
- [x] 完成 Windows/Linux 跨主机控制面验收：真实 UDP/TCP 同步，Windows 同 DB/同端口重启，去掉 bootstrap 后仍可读取恢复对象，revision 11 → 12 → 12。临时测试身份/目录/防火墙规则均清理。

B2 控制面前置已收口，可以进入 B3。这里不包含 SCM、Wintun/IP Helper 路由驱动、真实 SA、route-origin 安装 gate、物理断网/睡眠恢复或完整 B6 隧道验收；原 composition 条目中的这些后续组件分别由 B3/B4/B5 的明确任务承接。

### B3. IKEv2 与 ESP

- [x] 完成锁定 `ranet-lite` commit 的 [port map、license/provenance 与采用/重写决策](docs/photon-windows/ranet-port-map.md)；已在三个派生 codec 文件保留来源头，并交付完整 MIT notice；没有引入上游依赖。
- [x] 实现有界 codec/proposal、CBC/HMAC/P-256/PRF+、独立向量与 fuzz；单次 SA_INIT 与隔离 strongSwan 5.9.13 默认 proposals 实际互通，并通过加密拒绝响应证明双向 keymat，见 [验收记录](docs/photon-windows/ike-testing.md)。尚未完成认证或 CHILD，不将此结果视为隧道成功。
- [x] 分离 IKE codec/parser 与 initiator session state machine，实现 `IKE_SA_INIT -> IKE_AUTH -> 首个 CHILD_SA`。Ed25519/FQDN 绑定预先授权的 peer pin，校验双向 TS 收窄；隔离 strongSwan 使用生产连接生成器完成真实认证及 CHILD 安装，方向 key/salt 与 XFRM 一致。此项仅协议建链，不包含 ESP 数据包、Daemon 当前授权提交和 NAT-T/rekey。
- [x] 与 Photon StrongSwan 验证 ID encoding、raw Ed25519、NAT-T、proposal、retransmit、fragmentation 和错误通知。
  - [x] AUTH 的 SKF 分片有界重组、乱序/重复/丢响应重传，strongSwan 5.9.13/6.0.7 均通过真实多片握手；后续交换共用已认证消息入口与序号 owner。
- [x] 使用现有 Linux 连接生成器验证 Windows 与实际构建的 proposal 交集，覆盖首个 CHILD、CREATE_CHILD_SA 与双方发起的 rekey；依据 design §1.2 现场基线，不以改窄 Linux profile 代替兼容实现。
  - [x] 默认无 KE 路径、认证后的 PFS 拒绝兼容、独立 P-256 capability；两方向 CHILD/IKE rekey、outer IPv4/IPv6、XFRM key/salt 及实际内核 echo 均在 strongSwan 5.9.13/6.0.7 通过。
- [x] 实现 CHILD/IKE rekey、overlap、simultaneous rekey、DPD/liveness 与网络变化重连。
  - [x] 统一双向 exchange owner、原密文重传、Delete、nonce 冲突裁决、IKE 角色切换；真实双版本测试强制交叉双方 pending CHILD/IKE 请求，不以顺序 rekey 替代碰撞。
  - [x] Daemon 接入有界重传、定时 DPD、keepalive、失败销毁/重连、peer cutover、120 秒 overlap 上限；撤销、过期与 rebind 先阻断旧 generation。Windows VM 到两版本隔离 strongSwan 完成实际 AUTH/NAT-T、CHILD/IKE rekey 和四阶段内核 echo，见 [IKE 验收](docs/photon-windows/ike-testing.md)。物理睡眠/多层 NAT 产品矩阵仍归 B6。
- [x] 实现 tunnel-mode IPv4/IPv6 ESP、固定 SA SPI 校验、32 位 sequence、64 包 anti-replay、AEAD/padding/length 验证；序号耗尽拒绝并触发 rekey，验签失败不推进窗口，独立向量、并发与 fuzz 验证。
- [x] 实现 NAT detection 与 UDP 4500 IKE/ESP/keepalive 分流；隔离 strongSwan 完成真实 NAT-T AUTH 与双向 IPv4/IPv6 ESP 内核 echo。详情及实际构建版本见 [ESP 验收](docs/photon-windows/esp-testing.md)；不代表真实 NAT 设备、多层 NAT 或 Windows 跨主机隧道验收。
- [x] 接入多 SA SPI demux、有界 crypto workers/队列及当前授权 gate；业务路由与 Wintun 整链路仍由 B4 验收。
  - [x] 有界三 SA（old + simultaneous candidates）、双 crypto worker、64 项 ingress/completion 队列；generation、当前 gateway pin/contact、TS 和独立 packet policy 在提交/交付处校验，缺 B4 verdict 时默认拒绝。
- [x] 一个共享 UDP socket 承载 IKE/ESP/gossip；IKE 队列 16、ESP 64、gossip/控制分片 1200 字节预算，ESP ingress 不截断；Windows 逐包发送、1 秒写期限，generation 隔离网络重绑前后的写入。

B3 已完成上述协议、生命周期及双版本/Windows 跨主机验收；不代表 B4 系统业务隧道、B5 服务或 B6 全产品场景完成。最新证据与资源边界见 [IKE 验收](docs/photon-windows/ike-testing.md)。

### B4. Babel/SADR 与 Wintun

- [x] 实现 leaf-only Babel codec/neighbor/route selection；不转发 learned route，只 originate 本节点获授权 prefix。
  - [x] 单 gateway 有界 Neighbor/Leaf：Hello/IHU、周期与触发公告、请求、序号回绕、刷新/到期/撤回；只导出本地 origin，当前授权逐次检查。Daemon 与真实 ESP/Wintun 双栈链路、重绑及授权撤销/恢复通过。
  - [x] 隔离 BIRD 2.19.1 双栈互通：随机完整 Router ID、IPv4-via-IPv6、IPv6、本地公告/撤回、learned 不再分发、静默邻居超时通过；此项尚未跨 ESP。
- [x] Router ID 从 root pin、Zone 与 overlay 稳定推导，无独立持久状态；发布完整 64 位签名绑定，租约/碰撞/撤回 fail closed。Linux Daemon 从授权本地注入证据观察 BIRD 完整运行时 ID，经公共签名事务发布、续租及撤回；生产解析器真实 BIRD 验收通过，不能以低 32 位代替。
- [x] 实现 SADR lookup、ECMP/metric 切换和 route authorization gate，撤销后立即停止安装/使用非法 route。
  - [x] 有界 SADR lookup、目的/源最长前缀、稳定 ECMP/metric、过期与逐 lookup 当前授权；已接生产 owner，真实 IPv6 SADR 跨主机与不同 gateway 切换验收通过。
  - [x] 完整签名 origin/精确前缀、当前 SA 与双向包交付授权接入 pipeline；source-specific 仅收紧当前授权本机 host 使用条件，双向匹配、fallback、排队撤销及 race 通过，不扩大地址或转发授权。
- [x] Wintun 使用固定官方 API/binding，明确 DLL 来源、ring ownership、packet buffer 归还、取消与 shutdown。官方 0.14.1 AMD64 DLL 固定 SHA-256，1 MiB ring/64 队列；Windows 原生两次创建、写 ring、cancel/join、关闭后拒绝均通过，见 [来源与边界](third_party/wintun/README.md)。已接 Daemon 业务 pipeline，完整原生跨主机另验。
- [x] WindowsDriver 通过 IP Helper 管理 address/route/interface metric，使用 `Observe -> Plan -> Apply -> Re-observe`，不 shell out。
  - [x] 本机地址取授权非共享分配：host 使用原地址，子网选网络地址加一，仅配置及公告 /32、/128，自动公告保留主机地址的手动撤回；链路本地地址复用 Linux overlay/link/port generation 派生契约。
  - [x] 限定新建 Wintun LUID 与配置 split aggregate 的 IP Helper driver；Windows 11 原生双栈 DAD、幂等、漂移修复、撤销及带配置关闭通过。
  - [x] Daemon 异步设备配置与 DAD 就绪、当前 revision/generation 校验、Read pump 和停止/重绑回收接线；平台原生取消/重建/通知过滤与 composition race 通过。
- [x] 完成 `Wintun -> SADR -> ESP -> shared UDP` 及反向 pipeline 的 memory 与真实 interop 测试。
  - [x] Windows 原生 `UDP socket -> Wintun.Read -> Wintun.Write -> UDP socket` 双栈往返及地址/路由资源回收通过；此项未跨 ESP。分层证据见 [B4 验收](docs/photon-windows/babel-testing.md)。
  - [x] 内存设备、真实 ESP worker 与 shared UDP 双向集成：本机地址约束、控制包分流、双向撤销/到期、rekey overlap、队列背压和多前缀批包通过；console 无当前授权 pipeline 时默认拒绝。
  - [x] Windows 11 与真实 StrongSwan/BIRD 同一链路：双栈业务、显式重绑、签名 gossip 授权撤销/恢复、平台资源回收通过；IPv6 SADR 模式在 StrongSwan 5.9.13/6.0.7 均通过，见 [B4 验收](docs/photon-windows/babel-testing.md)。
  - [x] 两独立 gateway 实机切换：A 保持存活，由签名 profile 禁用触发停止旧设备/SA generation，B 认证并恢复双栈，旧 A 双栈业务持续拒绝；StrongSwan 5.9.13/6.0.7 与 owned 资源清理均通过。

B4 当前设计范围内的接线与分层验收完成；Windows 保持 leaf-only、仅一个 active gateway。
签名 Router ID 认领不构成抵御恶意 gateway 的端到端来源证明。SCM/IPC 和全产品验收由 B5/B6 继续推进。

### B5. Windows service、IPC 与 observation

- [x] 使用 `x/sys/windows/svc` 接入 SCM，并提供复用同一 composition 的 `run --console`；原生 LocalSystem 安装、停止、重启及初始化失败验收通过。
- [x] 网络变化通过 Windows notification 进入 Daemon；重建 UDP/IKE/route 时保持 owner/cleanup 顺序；沿用 IP Helper 通知接线和 B4 rebind 资源回收。
- [x] 使用 v1 named-pipe IPC，ACL 仅本机 SYSTEM/管理员；支持 status、peers、routes、diagnostics、stop；有界帧、超时、独占 owner 和服务端权限验证；配置修改通过重启应用，不提供 reload。
- [x] WindowsObservation 展示 Wintun、UDP、IKE/CHILD_SA、Babel 和 route 的实时状态；重新检查授权与过期，返回有界公开 DTO；离线只读 verified/config，不冒充 runtime。
- [x] Event Log/文件日志使用稳定 event id、severity 和敏感字段脱敏；文件日志最多 4 × 8 MiB；指标来自固定维度状态和有界计数，不增加 peer/IP 标签。

B5 服务主流程已完成两版本 StrongSwan 的真实 Windows 跨主机验收，见 [服务与控制接口验收](docs/photon-windows/service-testing.md)。
B6 仍单独覆盖睡眠恢复、物理断网、崩溃恢复、长时间稳定性及发布门槛。

### B5a. 本机 GUI 与托盘

2026-10-15 用户要求新增简单图形管理入口，按独立批次验证和提交。

- [x] 同一 executable 提供原生状态窗口和托盘，显示实时连接状态、active gateway 与授权路由；SCM running 不等同业务隧道 ready，IPC 不可用时清除旧状态。
- [x] 窗口及托盘复用现有 owned-service 安装/启动/停止操作；重启明确执行 stop/start；隐藏或退出界面不停止后台服务。
- [x] 配置编辑严格校验 YAML 与服务路径，原子保存并保留权限；检测已发生的外部变更，明确提示重启后生效，不增加 reload 或第二数据库 writer。
- [x] 完成 portable、Windows 原生与已登录桌面的窗口/托盘交互验收，区分非交互 API/控件测试与实际 Explorer 桌面证据。

2026-10-15：全仓检查、Windows 原生与 race 通过；已登录 Windows 11 桌面对完整 Linux gateway 的状态/托盘/启停/配置保存/重启及退出后双栈业务通过，后续既有服务回归和独立资源清理通过。配置编辑采用 YAML 文本，该批次首次身份导入使用 CLI；后续自动入网见 B5b，真实 Explorer 重启和 B6 门槛继续独立，见 [GUI 使用与验收](docs/photon-windows/gui-testing.md)。

### B5b. 首次自动入网

- [x] 缺失数据库时生成并保护本机身份，保存待授权 common state；已有或损坏数据库不覆盖，重启身份稳定。
- [x] 复用公共 Gossip 请求、诊断与授权接纳；待授权期间控制接口可用，不建立隧道/网卡/业务路由，授权同步后同进程继续连接。
- [x] GUI 展示入网状态、中文等待原因及可复制请求，停止/错误/已接纳时清除旧请求；保留 CLI 离线导入兼容。
- [x] portable、Windows 原生和真实空数据库到授权/双栈业务验收，明确合成身份与真实数据通路，完成独立清理和本地提交。
- [x] 多域跨页冷启动先收齐目录，再按父域层级和两个 pull/apply/fallback 槽推进，等待父域应用 ACK 后启动子域；真实 signed Store/Driver 回归复现旧故障并验证无需进程重启及 round 超时续传，见 [多域冷启动修复](docs/photon-windows/autojoin-testing.md#2026-10-16-多域冷启动同步修复)。

2026-10-15：全仓、六包 race、Windows 原生及完整网关验收通过；从空数据库生成本机身份，经错公钥拒绝/正确授权同步，在同 SCM 进程完成入网和真实双栈业务，重启身份稳定。修复生产请求的 RawURL 格式兼容及共享临时验证失败误入 10 分钟拒收缓存；严格时间/签名/权限校验和坏签名缓存保持。三阶段真实桌面截图、公开签名证据与前两轮失败均保留，独立清理通过，见 [自动入网验收](docs/photon-windows/autojoin-testing.md)。

### B5c. 图形配置选项

- [x] 将 YAML 编辑框替换为基本/高级配置表单，引导节点分开填写身份和地址并支持多条管理。
- [x] 完整往返现有配置字段，缺失配置可在界面创建；复用原有校验、原子保存、权限保留与外部变更检测。
- [x] 完成 portable、Windows 原生及已登录桌面配置编辑/保存/重启与自动入网回归，独立清理并本地提交。

2026-10-15：基本/高级设置支持完整配置及多网关、多引导地址，未知/无效已有配置不被默认值覆盖。全仓、两包 race、Windows vet 与原生测试通过；真实桌面最小窗口表单、引导节点增改删、无效输入拒绝、配置往返、保存不重启及重启双栈 MTU 生效通过。组合自动入网及后续服务回归通过，首轮列表高度调整前后的完整证据均保留，独立清理完成，见 [配置表单验收](docs/photon-windows/gui-testing.md#2026-10-15-配置表单验收)。

### B5d. 网关通配符

- [x] Windows `gateway.allowed_zones` 复用 Linux glob 规则，保留精确身份兼容，bootstrap 使用具体身份并匹配允许项。
- [x] 从当前 verified view 动态展开候选并确定排序、去重，保持原有身份/签名/权限验证及单活动网关行为。
- [x] 完成 parser、动态候选、授权拒绝、GUI 通配符保存往返、真实自动入网与双栈验收，独立清理并本地提交。

2026-10-15：全仓、四包 race、Windows vet 与原生回归通过。真实 Windows 从 `*.catofes.` 自动入网并认证具体网关，GUI 保存/重读 `*`、重启及双栈业务通过；后续服务回归和独立清理完成。原生回归同时修正已在前批复现的自动入网测试双端 worker 配置缺口，保留全部断言和生产限额，失败对比与连续重复证据保留，见 [网关通配符验收](docs/photon-windows/gui-testing.md#2026-10-15-网关通配符验收)。

### B5e. 首次配置与设置页整理

- [x] 缺少配置文件时自动进入首次填写，直接保存新文件；已有损坏、外部修改、权限及目录错误给出具体原因并保留保护。
- [x] 设置拆分为身份、网关与引导、分流路由、高级四页；网关规则与路由改为列表增改删，跨页保留输入。
- [x] 在真实 Windows 桌面以 exe 旁无 `config.yaml`、不同工作目录验证首次保存，再回归托盘、服务、配置往返和双栈业务；完成独立复核、清理和本地提交。

2026-10-15：全仓检查、两包 race、Windows vet 与 235 项原生测试通过；真实桌面首次保存不需重新读取，四页最小窗口、三组列表、配置往返、托盘、启停及重启双栈 MTU 生效通过。后续服务回归和独立资源清理通过；测试负例与脚本修正前的失败证据保留，见 [首次配置与分组列表验收](docs/photon-windows/gui-testing.md#2026-10-15-首次配置与分组列表验收)。

### B5f. 托盘直接运行 Photon

- [x] GUI 默认在同进程管理一个 Daemon，去掉安装服务入口及 GUI `--name`；CLI 服务模式独立保留。
- [x] 关闭窗口隐藏，退出托盘取消并等待 Daemon 释放资源；忙碌时退出不丢失，配置保存不改变当前运行快照。
- [x] 同数据库双实例拒绝且不操作外来进程，停用的旧 SCM 登记不影响新目录运行；真实桌面自动入网、列表、双栈、退出释放及换目录重开身份稳定验收。

2026-10-15：全仓检查、两包 race、Windows vet 和 240 项原生测试通过；真实已登录桌面完成自动入网、托盘隐藏、启停、配置及双栈、竞争实例保护、退出资源释放和换目录恢复原身份。独立 CLI SCM 生命周期回归与最终清理通过；本批移除 GUI 服务依赖，服务命令仍保留，见 [托盘直接运行验收](docs/photon-windows/gui-testing.md#2026-10-15-托盘直接运行-photon)。

### B5g. 原生界面整理

- [x] 统一系统控件主题、字体层次和强调色；主窗路由区伸缩、错误详情可选择滚动，轮询保留操作提示及文字选择。
- [x] 四页设置统一分组、对齐、输入示例和右下保存操作；每个顶层窗口独立处理 DPI，保持原配置/生命周期及权限语义。
- [x] 完整原生组 243 项通过，合成 96/144/192 DPI、字体、控件几何及 Tab 导航通过；真实 96 DPI 桌面四页最小窗口和完整托盘双栈验收通过。高 DPI 多显示器目检仍独立，见 [原生界面整理](docs/photon-windows/gui-testing.md#2026-10-15-原生界面整理)。

### B5h. 日志与公开诊断

- [x] 原生“日志与诊断”窗口显示当前连接的有界文件日志、Gossip / Peer 同步状态和公开诊断 JSON；复用原 IPC 与单 worker，支持暂停、刷新一次与复制。
- [x] 日志只读末尾 256 KiB / 1000 行，跟随当前或最后一次连接的固定路径，停止后可读历史；离线或 IPC 错误清除旧 Peer 和隧道详情。
- [x] 已登录桌面的真实日志/Peer/详情、暂停刷新复制、启停重连及双栈回归通过；253 项原生测试、全仓检查与五包 race 通过，见 [日志与诊断验收](docs/photon-windows/gui-testing.md#2026-10-16-日志与诊断窗口)。

### B5i. 业务地址等待与链路本地控制面

- [x] 公开诊断区分缺少可用业务 IP 分配和缺少本机公告；GUI 分别显示实际业务地址和真实用户态隧道链路 IPv6，不用空 Wintun 反推分配状态。
- [x] 已认证 SA 与有效 overlay 下，缺业务地址可保留仅 Babel 的 `fe80::` 控制面；无 OS 网卡或业务源地址，业务包双向拒绝，分配到达后自动升级原运行实例。
- [x] 真实 Windows 无业务 IP 入网、链路本地邻居在线、隔离网络首次分配后同进程/同 SA 双栈恢复通过；263 项原生测试、全仓/race 及独立清理通过，见 [业务 IP 与链路 IPv6 验收](docs/photon-windows/gui-testing.md#2026-10-16-业务-ip-等待与链路-ipv6)。

### B6. 验收、安全与发布门槛

- [ ] 跟进现有 `windows-test.catofes.` 的 IPv6 ICMP 丢包：2026-11-05 同一身份/配置、暖机后每目标 30 次，拆分版 More/Less/Neutron 为 30/27/27 次回包，原程序为 30/26/23；原程序亦复现，根因未定位，不将可达性或 GUI 验收当作链路稳定性通过，也不把短时顺序样本当性能改善证据。

2026-10-14：当前 Windows 性能经用户确认可接受；剩余性能优化不再作为继续推进其他 B6 事项的前置依赖。后续优先补齐生命周期、链路故障和发布验收，短时性能结果仍不替代 72h soak。

- [x] 合并 Linux RC.6/RC.7 的目录漂移一次刷新、拒绝记录展示、Gossip 窄读取与按 zone 持久化；保留 Windows 性能/当前授权门禁，补充 OpenState 的 RC.6 common 布局升级/revision 保留/二次启动不重写回归。全仓检查、七包 race、采样构建及 Windows 原生状态/策略 22 项通过；原 PS 数组解析包装失败保留，独立复核/清理完成。schema2 回退须恢复旧数据库，不替代业务/吞吐/72h/发布验收，见 [RC 合并记录](docs/photon-windows/b6-testing.md#2026-10-14-rc6rc7-合并与-windows-状态回归)。
- [x] 建立 Windows VM + 完整 Linux Photon gateway daemon 的可重复 test rig；`windows-full-daemon-smoke.sh` 运行真实 `app/photon daemon` 管理 XFRM/BIRD/Gossip，签名身份远程同步、双栈动态回程及 SCM 恢复场景在 StrongSwan 5.9.13/6.0.7 均通过；原组件 rig 保留作分层对照。
- [x] 里程碑 1：service、Wintun、split route、真实 gossip 与关闭重开；Linux gateway 补齐 Windows 初始缺失的签名 Babel identity，双版本 SCM/业务/落盘及崩溃后重启通过。
- [x] 里程碑 2：StrongSwan IKE_AUTH/CHILD_SA 与双向 ESP IPv4/IPv6；B3/B4 双版本分层及 B5/B6 原生服务双栈业务通过。
- [x] 里程碑 3：Babel 邻居、授权 route、SADR 与 gateway 切换；B4 两独立 gateway 的签名切换与 IPv6 SADR 双版本验收通过。
- [ ] 里程碑 4：rekey、loss/dup/reorder、sleep/resume、network change、revocation 与 crash recovery。
  - [x] 完整网关对持续双栈业务发起 CHILD/IKE rekey，StrongSwan 5.9.13/6.0.7 保持同 SCM PID/live generation，验证 SA 更替与后续业务；存在显著收包缺口，不计作无损或 loss/dup/reorder 验收，见 [重协商记录](docs/photon-windows/b6-rekey-testing.md)。
  - [x] 真实 loopback 地址新增/删除通知在同 SCM 进程触发重绑、新 SA 与双栈恢复，StrongSwan 5.9.13/6.0.7 均通过；不代表物理断网或睡眠恢复。
  - [x] 接入原生自动恢复通知，地址不变也主动重连；真实 API 注册/注销、模拟回调到 composition 的接线及并发关闭通过，不计作真实睡眠/休眠/Modern Standby 业务验收。
  - [x] 托盘模式在 PVE VM101 唯一虚拟网卡真实 link-down/up 后，同 GUI 进程自动恢复双栈业务与授权路由；观察到约 32.82 秒链路中断，独立定时恢复与精确配置还原通过。不代表 Wi-Fi 换网、多层 NAT 或 OS 睡眠；该 VM 报告睡眠/休眠不可用，见 [托盘故障验收](docs/photon-windows/tray-fault-testing.md)。
  - [ ] 延长托盘断网恢复后的控制面观察，验证新一轮 Gossip 同步；本轮双栈业务恢复时末次 peer 快照仍为 `pull_state=failed`，保留 `round_timeout` 日志，不能仅以业务通过判断完整控制面恢复。
  - [x] 完整网关容器隔离阻断 IKE/NAT-T/ESP：旧 SA 存活时双栈发送超时、双向 ESP 丢包计数、DPD 退役及同 SCM 进程新 SA/双栈恢复，StrongSwan 5.9.13/6.0.7 均通过；保留 Gossip，不计作物理换网或多层 NAT 验收。
  - [x] 完整网关出站 NAT-T ESP 密文 loss/duplicate/reorder：StrongSwan 5.9.13/6.0.7 对真实 Windows SCM 双栈各 7 点通过；实际密文复制/乱序、同 PID/generation/SA lease、应用完整性和逐阶段恢复均独立复核。仅覆盖 gateway → Windows、IPv4 外层及窗口内乱序，保留两次夹具失败和时钟校准证据，不关闭完整故障矩阵或其他 B6 门槛，见 [故障验收](docs/photon-windows/b6-impairment-testing.md)。
- [ ] teardown 必须只删除本产品 owned resource；覆盖 normal stop、partial startup、crash restart、uninstall 和未知残留冲突；当前临时 Wintun/address/route 销毁后重建，不增加持久资源 adopt/journal。
  - [x] Windows 11 强制结束本次 SCM 进程后，临时 adapter 自动释放，同 Bolt/新 SA/双栈恢复通过；同名外部网卡保护及失败创建清理原生通过。
  - [x] 直接运行的托盘按保留句柄精确强杀，实际异常退出 71；管道/路由/网卡/数据库释放，重开保持身份与文件 ID，新 IKE/CHILD 及真实双栈通过。最终正常退出与独立 PVE/Windows/容器清理通过，见 [托盘故障验收](docs/photon-windows/tray-fault-testing.md)。
  - [x] 已证实仍存活的外部 IP 接口占名时，SCM 明确失败退出、事件 104 且保留外部 alias/GUID；释放占名后，同配置/Bolt 重启双栈通过。
  - [x] 未证实存活外部接口的名称重复从首次当前命名失败起最多重试 30 秒，超时明确失败；过期结果/普通 revision 不延长预算，不删除未知残留。
  - [ ] 补齐长期真实 PnP 残留与完整生命周期期限的原生验收；不通过名字或单独的 `ERROR_DUP_NAME` 猜 ownership。
- [ ] codec/parser/state machine 持续 fuzz；portable 测试覆盖 Linux/Windows，管理员/driver 集成测试明确分层。
  - [x] IPC 长度帧与严格 JSON 请求分派新增 fuzz，各 15 秒通过，seeds/race/Windows 编译通过；不把短时 fuzz 算作持续验收。
  - [x] SKF 认证分片长序列 fuzz：乱序重复、认证失败、PMTU 重启、到期清理与 64 片恢复；20 秒探索、race 及 Windows 原生 seeds 通过。六包原生入口补齐 Babel/SADR，持续 fuzz 门槛保留，见 [SKF 验收](docs/photon-windows/skf-fuzz-testing.md)。
- [ ] 发布前完成吞吐/CPU/内存基线、72h soak、Authenticode、checksum、SBOM 和安装/升级/卸载测试。
  - [x] 建立完整 SCM/Wintun/ESP 链路的有界 UDP echo CPU/内存基线；双栈窗口 8/64 对照揭示单核饱和、低吞吐及明显超时。Nix 6.0.7 完整采样，Ubuntu 5.9.13 部分采样均保留；历史结果不覆盖后续优化，也不代表性能达标，72h 等门槛不随此项关闭，见 [基线记录](docs/photon-windows/baseline-testing.md)。
  - [x] 实际 SCM CPU profile 定位重复验签；分片完成 readiness 检查降频、事件内授权事实复用及单 owner 的有界纯签名验算复用。授权时效、撤销、权限、包地址与当前 SA 检查保留；全量测试/构建与 crypto、Windows race 通过。分轮 portable 与实机证据分别保存在 [逐包优化](docs/photon-windows/packet-path-performance.md) 和 [SCM 对照](docs/photon-windows/profile-testing.md)，不以单轮短时吞吐代替长期稳定性或发布验收。
    - 固定同一 SCM/StrongSwan 6.0.7 配置，最终窗口 8 双栈中位 17.14/17.42 Mbps（初始 0.206/0.200），窗口 64 为 17.70/17.49 Mbps；八点均无丢失/超期且恢复通过。服务 CPU 约 1.25–1.33 个逻辑核，剩余热点为准备、JSON 与分配，仍非链路极限或长期稳定性结论。
  - [x] 继续减少逐包准备与交接：不可变发布视图、精确策略到期、canonical 编码、ESP 输出分配、Babel/HasRoute、串行 AES、周期就绪检查、周期纯数学复用、UDP 收发锁和逐包分配分别验证并提交；撤销、地址、当前 SA/generation 与投递前重新检查保留。2026-10-12 用同一最终 credit 工具、1200 字节、8 秒发送重测六个冻结版本，完整 SCM 单流双栈由 16.02/16.11 达到 450.90/424.74 Mbps，零丢包；六组 36 点及恢复完成，独立清理通过。最新四流小窗口约 430 Mbps/0.39% 丢失，大窗口约 422 Mbps/7.6% 丢失；1 Gbps、72h 和发布门槛继续开放，见 [统一吞吐对照](docs/photon-windows/throughput-testing.md)。
  - [x] 实测此前锁定的 Ranet `24a24a2` 与当前 `9eaabcd` Windows 数据通路；两版双栈六点、原生回归与独立清理通过。当前研究夹具单流约 500 Mbps/零丢包，四流小窗口约 689/702 Mbps/丢失 3/2 包；采用静态 SA/路由并省略控制平面，不作为完整产品速度比值或 1 Gbps 验收，见 [Ranet 对照](docs/photon-windows/ranet-performance.md)。
  - [x] 补充逐层队列拒收诊断与完整服务复测；缺少稳定收益的连续取包尝试已回退。`84001ce` 接管同步出站明文，每包减少一次分配，交付前授权检查保留；全量检查、race 与 Windows 原生 20 项通过。冻结版本标准双栈单流约 461 Mbps（IPv4 有 1 个超期请求），四流约 442–459 Mbps，大窗口仍丢失约 7%。独立诊断轮的 317 Mbps 点在测量内发生就绪中断，不能作为平稳容量；两轮 12 点、恢复及独立清理均保留，1 Gbps 目标继续开放，见 [完整记录](docs/photon-windows/throughput-testing.md)。
  - [x] 隔离真实共享 UDP socket 的系统调用与发送包装成本；显式 IPv4 的 16 点和匹配产品 `[::]` 双栈设置的三轮 12 点分别完整保留。同一冻结研究程序在窗口 64、1264/1284 B UDP payload 下，双栈发送包装中位约 864/882 Mbps，1200 B 等效约 820/824 Mbps；省略 Wintun、加密、授权、reader 分流和主循环，不能当作完整产品吞吐或归因全部差额。回归、Windows 原生 11 项、逐包账目及自有资源清理通过，未新增产品模式或扩大队列，见 [I/O 对照](docs/photon-windows/outer-socket-io-testing.md)。

  - [x] 增加测试构建的真实业务包分段计时：1/256 采样、两个方向/业务与控制分类、窗口冻结、失败与未完成账目；普通空探针保持实际结构大小。全量检查、race、Windows 原生功能及 12 点 QPC/钩子零分配校准通过，修正旧 Wintun 生命周期测试对系统自发包的假设；同一清洁二进制四个完整产品 off/on 实例与独立清理通过。两轮 ESP 均值约 0.6–0.8µs、出站同步发送约 9.3–9.7µs、入队至消费约 400–465µs；尚待发送内部拆解与内核调用栈，不以两次重复的吞吐差额归因探针开销，见 [分段计时](docs/photon-windows/packet-timing-testing.md)。
  - [x] 将出站业务 UDP 交付再细分为写锁等待、连接状态校验、写期限设置及实际 write，schema 2 保留原六段；失败只记实际段，父/子与末尾退时在记账前整条拒绝。普通布局/空探针不变，全量检查、race、73 个 Windows 报告检查及原生 30 项功能/12 点零分配校准通过。两次清洁版本完整产品采样/资源清理通过，实际 UDP write 均值约 9.07–9.35µs，占父交付 elapsed Sum 约 90%，三个前置子段各不足 0.4µs；非 CPU 分账、非同版本 off 对照，具体内核调用栈和消费并行仍待研究。
  - [x] 完整审计发送字段的双锁写入不变量，删除两个发送入口已有写锁保护下的重复状态快照锁；所有动态检查、一秒写期限及同步所有权保持。全量检查、普通/诊断 race、12 个 Windows 原生功能及代次隔离子场景通过；四个完整服务旧新反序对照/清理通过，状态段两轮约 0.33–0.36→0.15–0.16µs。吞吐旧 459/505、新 525/497Mbps，仅两重复/区间重叠且第二轮反降，不承诺稳定吞吐提升；夹具执行位 setup 失败在新目录修复且原始证据保留。
  - [x] 补测 Wintun＋跨主机 UDP 的无加密组合路径及同口径分段计时；保留真实 raw64/leaf64/esp64、单 owner、共享 socket 和 1264B 外层长度。便携普通/race、原生 6 项功能/6 点零分配校准、双栈低压完整回包及三轮 off/on 的 12 正式/12 预热点与独立清理通过；marker 发布竞态在新目录修复，原失败与预热失包保留。关闭采样单流/四流中位 679/588Mbps，开启 608/547；无 AES 的四流 UDP write 仍约 9.94–10.39µs、Wintun write 约 0.62–0.77µs，Linux 单 socket peer 组级 CPU 约 0.82–0.91 核，未排除其约束或达到 1Gbps，见 [组合对照](docs/photon-windows/wintun-udp-timing-testing.md)。
  - [x] 保留相同 PWU1/Linux peer 与真实共享 AF6 UDP writer/demux，补齐无 Wintun 的三组六正式/六预热对照；新增 native 3 项、低压完整回包、独立数学及 owned cleanup 通过，私有 PS/清理准备失败保留并复核。单流/四流中位 722/659Mbps，四流 UDP write 7.34–8.04µs；四流 leaf/esp64 full 分别 423–577/874–995、超期 1379–1451，仍共用 owner/FD。新 checksum、供给/缓冲、callback、同进程 client CPU 和 RTT 边界不同，整体不可直接作 Wintun 因果差分；相同 Linux peer 组级 CPU 0.78–0.90 核且 kernel 占约 88%，1Gbps 继续开放，见 [同 peer 对照](docs/photon-windows/shared-peer-udp-testing.md)。
  - [x] 核对实际 VirtIO USO 配置并验证逐消息 1/2/4 个等长 frame 分段及普通 1284B 混长度后继；同 AF6/IPv4 peer 八帧内容/checksum 完整、socket 全局分段前后 0。另两帧普通 nil-oob WriteMsg 对照也返回 n=0，而 WriteTo 返回1284；两实验 wire 完整但 API 计数不符，Go/PS strict exit1 原件保留，采集/owned cleanup0。定位到 Go1.26.5 Windows WriteMsg 计数路径候选，不声称硬件执行、API 全通过、批发送提速或产品已实现，见 [USO 研究](docs/photon-windows/udp-segmentation-testing.md)。
  - [x] subagent 分别检索 Linux 分流/批处理与 Go Windows WriteMsg 官方资料，Root 补核 Tailscale 原作者实验、QUIC 加密对照及 Wintun/Microsoft 源码。明确四 inner flow 仍是同一外层 tuple/owner、mmsg 与 GSO/GRO 的区别，并核到 Go CL685436 的计数变化候选；没有把 Linux 多 Gbps 或论文比例外推成本站收益。资料调查完成，completion 分支、USO 容量、Linux 单变量批读及 1Gbps 继续开放，见 [公开研究](docs/photon-windows/udp-performance-research.md)。

当前证据与未完成门槛见 [B6 分层验收](docs/photon-windows/b6-testing.md)。

## C. 非当前主线

这些任务不阻塞 Runtime/State 收口和 Photon Windows vertical slice：

- [ ] Photon Android：Windows 核心稳定后另建项目，由 Kotlin `VpnService` 管理 TUN/protected socket/生命周期；不提前创建工程或公共抽象。
- [ ] 可选 Global Discovery Server 与 Relay Bootstrap Server；需先冻结 abuse/auth/rate-limit 模型。
- [ ] 可选 Admission 管理面：父 Zone inbox、approve/reject 和审计；不引入公网自动提交旁路。
- [ ] WireGuard + GRE/VXLAN 并行 TransportLink 实验；先做真实 netns/BIRD smoke，再决定封装和 provider-aware ownership。
- [ ] SRv6 与额外 policy-routing/system-route audit；Windows IPv4 内网接入的具体规划见 D8，独立于 D0–D7 的代理整合。
- [ ] 跨数据面 rotate smoke、Observer 拓扑/zone tree/metrics datasource 增强。
- [ ] 多进程/外部数据库修改协调：先证明 bbolt 文件锁之外确有需求，再评估显式 flock/fsnotify；不得引入第二 writer。
- [ ] 远期再评估自动 IPsec orphan cleanup；当前几乎不需要考虑。只有 connection/SA/XFRM 都具备不可与其他项目混淆的 Photon ownership 证明时才允许进入普通 reconcile，并必须复用既有 teardown 路径，不能并存第二套删除实现。

## D. Windows 后台独立、可替换前端与双 TUN

后台与原生 GUI 已拆分，日常界面和代理由独立的 [Photon-FlClash](https://github.com/HiggsNet/photon-flclash) 提供。统一入口提供状态、隧道、节点、路由、服务、诊断、多代理选择、配置和授权。原生 GUI 保留，权限拆分和完整共存矩阵继续跟踪。

目标与边界：

- `app/photon-windows` 只承载后台、服务和 CLI；`app/photon-windows-gui` 承载原生窗口和托盘。FlClash 前端作为等效的同级应用接入，继续维护原生 GUI 或替换它均不需要移动网络核心。
- 已锁定并复用 [FlClash](https://github.com/chen08209/FlClash) 的前端、代理配置与 Mihomo 集成；由本地具体协调逻辑连接 Photon 的可信 service 视图、代理配置和网络生命周期，不预建通用代理后端框架。
- Photon 唯一拥有 Gossip、身份、可信状态和 bbolt；代理核心与前端不直接打开 Photon 数据库，不另建 Gossip 或并行连接状态机。代理业务不经过控制 IPC 或 Photon 控制事件循环。
- Photon TUN 承载授权内网 IPv4/IPv6，Mihomo TUN 承接需要代理分流的应用流量；到内网 SOCKS5 endpoint 的连接经 Photon，到 Photon 公网对端的外层通信经实际网络出口。代理可以依赖 Photon，Photon 引导及建隧道不能反向依赖该代理。
- `photon-services` 继续生成服务端 GOST/Compose 部署 artifact 并发布服务；客户端消费现有 `service.socks5.v1` 生成 Mihomo 配置，不把服务端 manifest 直接作为客户端订阅。
- [Photon Proxy](docs/photon-proxy.md) 已有七层转发和可信端点目录，多跳代理链仍见 [设计草案](docs/photon-proxy-design.md)。本节直接使用已发布的 SOCKS5 服务。
- 首版面向 Windows；单 TUN 数据面融合、Android、多级应用层代理链与 Windows SRv6 不作为首版前置条件。原 B6 的未完成验收继续保留。

### D0. 先拆分 Windows 后台与原生 GUI

- [x] 将原生窗口、托盘、表单、资源和相关测试迁入 `app/photon-windows-gui`；后台入口删除 GUI 分派，两个程序独立构建和打包，迁移保留已有未提交界面修改。
- [x] GUI 只持有自有后台子进程、配置编辑和公开展示状态；后台独占 Daemon、Gossip、身份数据库和网络资源。复用 v1 帧协议，核对启动 PID、实际配置摘要和数据库路径。
- [x] 覆盖真实独立进程的启动、查询、停止、重启、配置保存后应用、身份稳定、竞争实例拒绝、前端连接丢失与后台崩溃；失败时清除旧状态，退出等待自有后台清理完成。
- [x] 更新 Windows 构建、便携包、CI 与原生/桌面夹具；Go 1.25.14 全仓测试、相关三包 race、Windows 交叉编译、包内容回归与 Windows 11 七包原生测试通过；CI 仅更新入口，未提交/触发线上运行。
- [x] 使用原有 `windows-test.catofes.` 完成拆分后已登录桌面的 10 项原生 UI 测试、13 帧页面检查、配置校验/同值保存、托盘隐藏、停止/重连与现有 IPv6 业务；1280 字节 IPv6 包三轮共 9/9 回包，保存不重启，停止/退出释放后台、网卡及路由，原配置字节恢复且数据库文件身份不变。
- [ ] 补齐拆分后的 IPv4/双栈跨主机及其他 opt-in 验收；本次 test 配置只有 IPv6 分流，不新增授权或 IPv4 地址来扩大测试范围。现有远端 ICMP 丢包继续由 B6 单列跟进。
- [ ] 将普通用户读取/特权管理、配置保存接口和可信 service 目录作为后续管理接口切片；本轮沿用现有管理员模型，不通过放宽管道 ACL 提前宣称权限隔离。

完成标准：原生 GUI 已成为独立 APP，通过公开接口管理独立后台；更换前端不需要重写网络核心。源码、便携包、Windows 原生与真实桌面证据分别记录，未完成项目不因目录拆分而关闭。

2026-11-05：已迁移 53 个现有 GUI 文件；删除 GUI 持有 Daemon/直接读取在线状态的旧路径，改用独立后台与私有流。生产代码增长来自启动握手、进程回收和流协议生命周期，不新增网络状态 owner。Windows 原生结果和跳过范围见 [原生验收](docs/photon-windows/native-testing.md#2026-11-05-后台与原生-gui-拆分验收)。
同日按用户要求直接使用既有 test 身份完成真实桌面与 IPv6 验收，见 [桌面记录](docs/photon-windows/gui-testing.md#2026-11-05-拆分后的既有-test-身份桌面验收)。

- [x] 按用户要求删除 Windows test 账户下 25 份旧实验程序/旧发布包及 7 个旧测试任务，合计约 278 MiB；临时归档也已删除。保留新版后台与原生 GUI、驱动、test 身份、配置、日志及原有身份备份；清理后旧目录内 EXE/ZIP 与旧任务均为零。

### D1. 先验证双 TUN 的真实可行性

- [ ] 在隔离 Windows 环境中用现有 Photon 与锁定版本的 FlClash，手工配置一个真实内网 SOCKS5 endpoint；分别记录 Photon 单独、代理单独及双 TUN 共存时的网卡、路由、DNS 和实际出口。
- [ ] 建立最小防回环设置：Photon 公网对端及引导通信绕开代理；内网与 SOCKS5 endpoint 走 Photon；普通公网应用按代理规则分流。分别验证 IPv4/IPv6 外层与目标，记录不支持的组合。
- [ ] 用真实内网 IPv4/IPv6 业务、经 SOCKS5 的 TCP 与 UDP 业务以及抓包验证三条路径；确认 Photon 外层包没有重新进入 Mihomo，SOCKS5 连接没有再次代理自身。
- [ ] 验证两个启动顺序、代理开关及配置刷新、Photon 断线重连；记录是否出现持续网络重绑定、DNS 循环或路由振荡。与 Photon 单独运行比较吞吐、CPU、RTT 分位数和丢包，保留环境、配置与原始数据。

完成标准：有真实 Windows 的路径与恢复证据，先解决共存阻断项，再进入完整产品整合；仅编译或 SOCKS5 端口可连接不算通过。

### D2. 提供可信服务目录的本地只读接口

- [x] 从 Photon 已验证状态投影当前有效的 SOCKS5 服务，复用现有 service parser、assignment 授权和时间/撤销校验；返回 owner、region、endpoint、可用状态与诊断，不将发现或签名有效等同于本机可达及用户已授权使用。
- [ ] 为前端和配置生成增加有界、可识别 daemon instance 与视图版本的公开 DTO；处理完整快照、截断失败、重连、到期和撤销。沿用现有 Windows named-pipe 信任边界，明确普通用户读取和特权操作的权限方案。
- [x] 按实际需要选择有界轮询或独立通知；现有控制管道串行接收请求，不能直接套用长轮询而阻塞 status/stop。不返回私钥、完整数据库或任意管理/签名能力。
- [x] 以真实签名状态覆盖新增、多 endpoint、撤销、assignment 失效、过期、损坏记录、daemon 重启和 IPC 失联；明确失联缓存期限及新连接/已有连接的处理，不无限保留旧节点。

### D3. 将 service 目录转换为 Mihomo 配置

- [x] 将用户明确允许的 owner/region/endpoint 转换为 SOCKS5 节点及代理组；采用稳定标识与确定性输出，服务刷新保留用户选择，名称冲突和节点消失有明确行为。
- [ ] 支持 IPv6 服务地址和 IPv4/IPv6/域名目标；分别验证 TCP CONNECT 与 UDP ASSOCIATE，包括服务端返回的 UDP relay 地址和动态端口的实际可达性，不因打开 `udp` 配置就宣称 UDP 已可用。
- [ ] 分清 Photon 自动维护的节点/路由边界与用户的订阅、分流规则、代理组和偏好；明确冲突优先级，原子生成并验证有效配置，失败保留上一份仍满足当前授权的配置并展示原因。
- [ ] 优先验证局部 provider/配置更新；服务目录变化不应无条件重建两个 TUN。授权撤销时旧节点及相关已有连接按契约失效，不能仅从界面移除。

### D4. 固定路由、DNS 与网络变化的职责

- [ ] 为本机可接入的 Photon 内网前缀、SOCKS5 endpoint 和 UDP relay 维护实际路由边界；前缀来自本机配置与可信授权，不能仅排除 RFC1918/ULA，也不能只写 Mihomo `DIRECT` 规则代替系统路由安排。
- [ ] 为 Photon 的 Gossip、object-pull、IKE/NAT-T 与域名引导建立独立网络出口；结合 Windows socket 绑定与必要的精确对端路由验证双栈行为。处理对端地址变化和实际出口切换，不依赖启动时的默认路由或只绑定源 IP。
- [ ] 对经 Photon 连接的代理节点与普通公网直连分别选择合适出口；验证 FlClash 的接口自动检测、全局绑定和逐节点绑定，避免把内网服务连接强制送到物理网卡。
- [ ] 根据实际出口和资源归属调整 Photon 网络变化检测：代理网卡/路由更新不应造成反复重连，真实物理换网及影响对端可达性的路由变化仍必须触发恢复；不按网卡名称猜归属或忽略所有虚拟网卡。
- [ ] 明确内网域名、公共 DNS 和代理引导解析的路径；处理 Fake-IP 与内网/隧道地址冲突及 Windows strict-route 的 DNS 影响。验证内网真实地址解析、断线与恢复，不让启动所需 DNS 依赖尚未建立的代理。
- [ ] 检测本地 LAN 与远端内网重叠并给出明确选择/错误；测量实际 ESP/代理及后续封装路径的 MTU、PMTU 和大包行为，不机械按两个 TUN 将 MTU 扣减两遍。

### D5. 整合后台生命周期与故障恢复

- [ ] 将现有默认托盘内嵌 Daemon 与 SCM 可选模式迁移到统一前端使用的明确后台归属；通过现有独占和 ownership 验证防止旧托盘、新前端与服务同时启动两个 Photon owner。
- [ ] 按“Photon 引导与内网就绪 → 所需代理 endpoint 路径就绪 → 启用代理接管”推进；等待期间可显示状态与取消，停止/失败按逆依赖关闭，不能用 SCM running 代替数据面就绪。
- [x] Photon 连接和代理接管分别由用户控制。选用 Photon 节点只切换配置，关闭 Photon 时普通配置照常运行，Photon 配置保留接管并拒绝无法转发的流量，隧道重连后自动恢复节点。实际 Windows Core 崩溃与资源回收仍归 D7。
- [ ] 明确仅内网、系统代理和 TUN 接管的用户选择，以及代理/Photon/IPC 故障时每种模式的行为；选定需代理的流量失败时不静默改成公网直连，用户主动关闭代理时的恢复行为可解释。
- [ ] 覆盖部分启动失败、单个核心崩溃、配置更新失败、重启和卸载；只回收匹配 ownership 的路由、DNS/系统代理设置、进程和网卡，保留外部修改及其他 VPN，必要恢复数据只保存最小内容。

### D6. 接入已选定的 FlClash 前端

2026-11-06：Photon 已成为 Windows 侧栏一级入口，提供六个详细页面与多选服务。完整 Windows release 已构建；真实桌面六页切换、控件多选及经 FlClash 的三个 HTTPS 代理出口已通过。双 TUN 的恢复、DNS 和更多网络组合继续由 D1/D4/D7 跟踪。

- [x] 固定 FlClash v0.9.3 (`be847366`)、其 Mihomo (`024245dc`) 和 prism_ui (`63450c0a`)；新增 `app/photon-flclash` 的版本锁、最小上游补丁、独立 overlay 与可重复源码准备脚本，避免直接维护一份完整上游源码副本。
- [x] 增加“工具 → Photon”原型页，复用现有私有流启动/停止独立后台并展示状态、地址与连接数量；核对启动 PID/配置摘要/状态路径，安全模式禁用，页面销毁不停止后台，应用退出统一回收。协议、controller、页面及上游退出/widget/lint 回归已验证，见 [接入记录](https://github.com/HiggsNet/photon/blob/windows-v0.7.20/app/photon-flclash/README.md)。
- [x] 在 Windows VM 用相同 Dart 适配器连接既有 test 身份：取得内网地址并进入 tunnel ready，More IPv6 ping 2/3，首包超时；退出后后台、网卡、路由均为零，配置摘要与数据库文件身份保持不变。此项不是完整 FlClash 桌面或双 TUN 验收。
- [x] 完整 Windows 统一窗口、真实原生构建及便携打包脚本通过；配置路径和多选持久化、六页查看与真实控件验收已通过，最终便携版已在已登录桌面打开并连接原有 test 身份。
- [x] 新建首份配置、编辑 Photon 设置和离线授权导入接入 FlClash；两个前端共用后台的校验、权限保留和冲突检测。
- [x] 便携版界面以普通权限启动。Photon 按次通过 UAC 提升自己的后台，核对通信两端进程及获批启动时的配置摘要。Mihomo 的 TUN 沿用 FlClash helper。
- [ ] 完成安装版普通账户流程，复用已安装的受控后台，覆盖管理员代输凭据、已有身份接续、配置编辑、离线授权导入及其他账户拒绝访问。

- [x] 在锁定的 FlClash 源码上接入 Photon 本地接口，统一显示入网授权、内网连接、代理服务、当前出口和错误原因；界面不直接持有网络状态机或写数据库。
- [x] 复用代理组、分流、连接、日志及托盘交互；内网与代理独立开关、阻断/重新选择、停止/重连后代理恢复已通过真实桌面测试。应用退出等待后台，原有上游退出回归通过；完整故障矩阵另跟踪。
- [ ] 完成原生客户端到统一客户端的安装迁移，覆盖现有身份与配置接续、服务权限。
- [ ] 用 FlClash 从空数据库完成首次自动入网端到端验收，暂缓。

2026-11-06 本批进展：

- [x] 六页状态详情、多选 SOCKS5、手选/自动/负载均衡组、配置路径与选择持久化、过期/撤销处理、仅更新自有配置；`a4a993c5`，99 项回归通过。
- [x] 实际 Windows 控件操作已通过，11 个服务发布者/33 个端点可见；经 Mihomo 的洛杉矶/新加坡/东京 HTTPS 出口分别为美国/新加坡/日本。
- [x] 定位并补充真实出口路径观察：只在实际源地址、下一跳或所用接口发生变化时重连；无关虚拟网卡不触发整体重建。Windows 原生测试覆盖无关 TUN 变化、实际路由切换及恢复；真实网络共存继续验证。
- [x] 完成 Photon 引导域名真实 DNS/Fake-IP 排除的最小双 TUN 验收；修复开启代理后网关域名变为 198.18.0.x 的反馈回路，普通应用 TUN HTTPS、显式代理和 More IPv6 1232 字节 3/3 同时通过。完整矩阵保持未完成。
- [x] 自动择优、负载均衡、清空选择阻断、重新勾选、停止并重连后的 TUN 恢复均通过真实应用测试；`61b5cfac`，101 项相关回归通过，原配置字节未变。
- [x] 产出约 66 MB Windows x64 便携测试包，附运行库、驱动、许可文件和逐文件校验和；包中不含测试身份，测试桌面入口 `Photon (FlClash)` 可直接打开。尚未公开发布/签名或完成安装器验收。
- [x] 真实 UDP ASSOCIATE：经本地 Mihomo 和洛杉矶/新加坡 SOCKS 服务查询 IPv4 DNS 返回应答。
- [ ] 跟进东京 Neutron 端点同一 UDP DNS 查询超时；该端点 TCP HTTPS 正常，不将其他地区成功算作它的 UDP 验收通过。

### D7. 共存验收与可分发产物

- [ ] 完成双栈内网和真实代理 TCP/UDP、DNS、两种启动顺序、节点新增/撤销、代理开关、配置刷新与 IPC 失联矩阵；记录实际内网地址、代理出口及外层抓包证据。
- [ ] 验证物理换网、睡眠恢复、Photon/Mihomo 分别崩溃、后台重启、其他 VPN 共存和未知残留冲突；不将模拟回调或 VM link-down 等同真实睡眠验收。
- [ ] 在相同硬件、网络与负载下比较 Photon 单独、双 TUN 直连/代理的 CPU、内存、吞吐、延迟分位数和丢包；记录长期运行及开关/更新后的恢复，不用单个平均值判断架构成本。
- [ ] 产出锁定依赖的 Windows 安装包与便携包，完成安装、升级、回滚、卸载、自有资源清理和真实已登录桌面验收；构建/本机测试、CI、签名与校验和、发布及实际部署分别记录，沿用 B6 适用门槛。

完成标准：普通用户能在一个客户端完成入网、内网访问、选代理与网络接管；关闭代理仍能按所选模式正常使用内网，故障不会形成流量回环或静默绕过代理。

### D8. 后续 SRv6 与 IPv4 内网扩展

- [ ] 先区分已有 Photon IPv4 路由接入与需要 SRv6 的部署需求；明确 Windows 接收的可信信息至少包含目标前缀、网关/出口、SID 或策略引用、授权和有效期，分别定义控制面分发与数据面行为。
- [ ] 对比“Windows 经 Photon 将普通 IPv4 包交给 Linux SRv6 网关”与“Photon Windows 用户态执行所需 SRv6 封装/处理”，按真实需求确定首个切片；不要求 Mihomo 或 Windows 系统原生理解 SRv6，也不将 IPv4 over IPv6 自动称为 SRv6。
- [ ] 定义回程路由、IPv4 源地址/NAT 选择、多内网地址重叠、MTU/ICMP 差错及策略撤销；完成真实双向业务和网关/策略切换后再宣称支持，继续遵守 D4 的出口边界。

## 下一步执行顺序

1. A5 本轮 Linux 配置、纯策略与 Driver 边界已收口；后续维护保留 app 的 owner 读取、调度、revision guard 和提交顺序，不继续为了文件数搬迁。
2. 旧 aggregate schema 的入口、fixtures 与版本承诺审计已完成；仓库目前未声明直接升级截止版本，现有兼容继续保留。
3. 发布计划确定截止版本后，按独立范围退出 aggregate decoder、partitioned cleanup 迁移和 root 修复；不能按文件名一次删除。
4. CLI 壳只随上述 owner 迁移逐步进入 `internal/photoncli`，不单独进行目录搬家。
5. Windows B1–B5 当前设计范围已完成；继续 B6 的真实生命周期、链路故障、性能与发布门槛。保留各场景独立证据，不以组件或短时测试替代物理睡眠、72h soak 或正式发布验收。
6. D0 拆分、D2 可信目录、D3 多选配置与 D6 界面已分批推进，便携客户端已完成真实 Windows 双 TUN 和 DNS 验收。首次自动入网端到端、普通用户权限及完整恢复矩阵仍待验证。
7. 后续代理工作先做 D1 的双 TUN 共存实证，再按 D2 → D3 → D4 → D5 和所选前端推进到 D7；D1 包含最小路由/DNS 防回环设置，D4 完成动态变化及产品级收口，每批独立验证与更新状态。
8. D8 独立推进 SRv6 需求与网关/客户端方案，沿用已验证的双 TUN 边界，不阻塞现有 SOCKS5 的客户端整合。
- [x] 用户已选择 FlClash；建立同级 `app/photon-flclash`，锁定上游/子模块、Flutter 3.47.6 和 Go 1.27.1。Windows 构建脚本只附带独立 Photon 后台与现有 Wintun，并保留上游许可证和校验和；完整 Windows 构建、打包脚本和便携版桌面连接已通过；共存完整矩阵、安装升级及正式发行验收继续由 D7 跟踪。
- [x] 已核对上游配置合成和 helper 生命周期，完成真实 Windows 构建及多选服务/三个代理出口的控件验收；后续持续验证 TUN、DNS 与动态配置，不能仅凭网卡创建宣称共存完成。
