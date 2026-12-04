# Photon Windows v0.8.0

- Windows 后端使用双向 TLS 1.3 长连接同步 Gossip 目录与 Zone 快照，握手携带签名委派链，解决冷启动认证缺少本地委派的问题。与旧版节点通信时仍支持 UDP 目录和短 TCP 对象拉取。
- 首次自动入网复用一条 TLS 会话同步目录和快照。至少需要一个已升级、TCP 可达且已同步该节点委派的 bootstrap。
- Proxy v2 客户端重启可复用签名身份。Windows 纯客户端在开流和查看端点时按需刷新目录。

附件提供 Windows amd64 原生便携包和 SHA256 校验文件。请完整解压后运行，升级时沿用现有配置和数据库。Photon-FlClash 通过独立仓库发布捆绑新版后端的 ZIP 和安装器。
