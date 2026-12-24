# hairpin-proxy

基于 **WinpkFilter (`ndisrd.sys`, NDIS 6.x LWF) + Rust (`ndisapi` + `tokio`)** 的 Windows 按应用透明代理，采用 **L2/L3 发夹 NAT（Hairpin NAT）** 方案，无需自研用户态 TCP/IP 协议栈，直接将改写后的报文回注 Windows 原生 `tcpip.sys`。

> 完整架构设计与工程演进路线见 [`docs/architecture.md`](docs/architecture.md)。

## 当前状态

当前仓库已实现可编译、可运行的 **TCP 发夹 NAT + L2 异步合并查表引擎**：

- **WinpkFilter 批量收发与出站单向拦截**：仅开启 `MSTCP_FLAG_SENT_TUNNEL`（避免无关入站流量跨内核/用户态拷贝），使用 `read_packets_unsorted` / `send_packets_to_*_unsorted` 批量处理，并通过 RAII 守卫在退出或异常时恢复网卡模式。
- **L2/L3 发夹 NAT 与全量软件校验和**：互换 MAC 与 IPv4、改写端口，按 IPv4 `Total Length` 截取并重算 IPv4 / TCP 校验和（兼容 Checksum Offload，拒绝分片包）。
- **无锁热路径 L1 NAT 表（含 Bypass 负缓存）**：基于 `DashMap` + 原子时间戳，热路径仅持共享读锁；区分未 accept、活跃、关闭宽限期（Grace Period）与短 TTL Bypass 负缓存，避免尾部 `FIN-ACK` / `RST` 丢失、短时间端口复用错配以及未代理流重复穿透查表。
- **L2 异步合并查表（Deferred + Coalesced Lookup）**：热路径遇到未知首包时通过线程本地 `PendingSlotPool` 零拷贝暂存（带 `generation` 防 ABA）并立即返回，绝不阻塞包循环；后台独立解析线程将并发涌入的多个请求合并为单次 `GetExtendedTcpTable` / `GetExtendedUdpTable` 快照拉取（复用 4 字节对齐缓冲区 + 批次内 PID 去重），写入 L1 后唤醒驱动线程批量回注，满载或超时自动 Fail-Open 放行。
- **Tokio 多端口分片透明代理**：在 `0.0.0.0` 上并行绑定多个本地监听端口，按 `AppPort % shards` 分流；支持 RFC 1928 上游 SOCKS5 握手（含全流程超时）或直连调试模式。

## 快速开始（Windows）

### 1. 前置准备

1. 安装官方已签名的 [Windows Packet Filter (WinpkFilter)](https://www.ntkernel.com/windows-packet-filter/) 驱动（`ndisrd.sys`）。
2. 编译二进制（需 Rust 1.80+ 与 MSVC 工具链）：
   ```powershell
   cargo test
   cargo build --release
   ```
3. **添加 Windows 防火墙入站放行规则**（发夹 NAT 回注的报文会被防火墙视为外部入站流量）：
   ```powershell
   New-NetFirewallRule -DisplayName "hairpin-proxy" `
     -Direction Inbound `
     -Program "$PWD\target\release\hairpin-proxy.exe" `
     -Action Allow
   ```

### 2. 运行示例（需管理员权限）

```powershell
# 1. 查看所有 TCP/IP 网卡索引
.\target\release\hairpin-proxy.exe --list-adapters

# 2. 拦截指定程序（如 curl.exe）并转发到本地 SOCKS5 代理（127.0.0.1:1080）
.\target\release\hairpin-proxy.exe `
  --adapter 0 `
  --upstream 127.0.0.1:1080 `
  --match-exe curl.exe

# 3. 代理多个路径并排除本地代理客户端，防止回环
.\target\release\hairpin-proxy.exe `
  --adapter 0 `
  --upstream 127.0.0.1:1080 `
  --match-exe "d:\worktools\" `
  --exclude-exe clash-verge.exe
```

## 演进路线

- [x] TCP L2/L3 发夹 NAT 核心改包、软件校验和与单元测试
- [x] WinpkFilter 批量收发循环、冲突检测与 RAII 恢复
- [x] Tokio 多端口分片监听 + 上游 SOCKS5 TCP CONNECT
- [x] L2 异步合并查表（Deferred + Coalesced `GetExtendedTcpTable` / `GetExtendedUdpTable`）
- [ ] L3 ETW (`Microsoft-Windows-Kernel-Process`) 进程元数据缓存与进程树继承
- [ ] UDP 透明发夹重定向与 SOCKS5 `UDP ASSOCIATE`
- [ ] WinpkFilter Fast I/O 共享内存通道 + 内核静态过滤表前置分流
- [ ] Named Pipe 控制面与独立 GUI/CLI 前端

## 许可证

代码采用 MIT License（注意：WinpkFilter 驱动本身受 NT KERNEL 独立授权条款约束，免费版仅限个人、学术与评估用途）。
