# hairpin-proxy

基于 **WinpkFilter (`ndisrd.sys`, NDIS 6.x LWF) + Rust (`ndisapi` + `tokio`)** 的 Windows 按应用透明代理，采用 **L2/L3 发夹 NAT（Hairpin NAT）** 方案，无需自研用户态 TCP/IP 协议栈，直接将改写后的报文回注 Windows 原生 `tcpip.sys`。

> 完整架构设计与工程演进路线见 [`docs/architecture.md`](docs/architecture.md)。

## 当前状态

当前仓库已实现可编译、可运行的 **TCP 发夹 NAT + 自动多物理网卡动态热切换 + L1/L2/L3 三级进程归属与完整规则引擎**：

- **自动多物理网卡挂载与动态热切换**：默认自动识别并挂载所有在线的物理 IPv4 以太网帧网卡（有线以太网 / Wi-Fi / USB 网卡，自动过滤 WSL、VMware、Hyper-V、TUN 与 APIPA 虚拟/未就绪接口），并订阅 `NotifyIpInterfaceChange` + `NotifyUnicastIpAddressChange`（双阈值防抖防饿死）在拔插网线、切换 Wi-Fi、DHCP 续约或休眠唤醒时自动热挂载/热卸载；同时兼容 `--adapter` 手动按序号、友好名称或 GUID 固定单卡/多卡。
- **WinpkFilter 批量收发与出站单向拦截**：仅开启 `MSTCP_FLAG_SENT_TUNNEL`（避免无关入站流量跨内核/用户态拷贝），使用 `read_packets_unsorted` / `send_packets_to_*_unsorted` 单循环批量处理多网卡流量，并通过 RAII 守卫在退出或异常时恢复所有网卡模式。
- **L2/L3 发夹 NAT 与全量软件校验和**：互换 MAC 与 IPv4、改写端口，按 IPv4 `Total Length` 截取并重算 IPv4 / TCP 校验和（兼容 Checksum Offload，拒绝分片包）。
- **无锁热路径 L1 NAT 表（含 Bypass 负缓存）**：基于 `DashMap` + 原子时间戳，热路径仅持共享读锁；区分未 accept、活跃、关闭宽限期（Grace Period）与短 TTL Bypass 负缓存，避免尾部 `FIN-ACK` / `RST` 丢失、短时间端口复用错配以及未代理流重复穿透查表。
- **L2 异步合并查表（Deferred + Coalesced Lookup）**：热路径遇到未知首包时通过线程本地 `PendingSlotPool` 零拷贝暂存（带 `generation` 防 ABA）并立即返回，绝不阻塞包循环；后台独立解析线程将并发涌入的多个请求合并为单次 `GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL)` / `GetExtendedUdpTable(UDP_TABLE_OWNER_MODULE)` 快照拉取（带 `liCreateTimestamp` 时间戳与 8 字节对齐复用缓冲区），命中 L3 缓存直接 O(1) 读取预计算规则并回注，满载或超时自动 Fail-Open 放行。
- **L3 ETW 实时进程元数据缓存与启动预计算**：启动时通过 `CreateToolhelp32Snapshot` 按父先于子拓扑顺序预热并预计算运行中进程，订阅 `Microsoft-Windows-Kernel-Process` ETW 会话（基于 TDH 解析 `ProcessStart` / `ProcessStop` 及短命进程 `ImageName` 回退），主表 `ProcessMap` 以 **`(PID, ProcessCreationTime)`** 为复合主键，配合符号链接/Junction 展开与规范小写路径、连接时间戳消歧及 60s 退出宽限期 GC，彻底避免高频短命进程 PID 复用导致的规则错配；新进程启动即跑规则引擎并将预计算结果直接缓存在 `ProcessMap` 中。
- **多优先级规则引擎与上游端口自动防回环**：
  1. **强制排除名单（最高优先级）**：强制排除自身 PID、系统进程（0/4）、**根据本机 `--upstream` 端口自动反查的代理监听进程及其子进程**（兼容 IPv4 与 IPv6 双栈 `[::]:port`，每 2 秒动态刷新以应对代理晚启动/重启，可用 `--no-auto-exclude-upstream` 关闭），并与用户手动指定的 `--exclude-pid` / `--exclude-exe` / `--exclude-dir` / `--exclude-tree` 取并集共存，彻底防止代理死循环。
  2. **精确绝对路径**：如 `D:\EnvA\python.exe` 与 `D:\EnvB\python.exe` 完全隔离（支持符号链接展开对齐）。
  3. **目录前缀 / Glob 通配符**：支持 `--match-dir`、末尾 `\` 目录前缀以及路径感知 Glob（单段 `*`/`?` 不跨 `\`，跨目录 `**` 如 `D:\WorkTools\**`）。
  4. **进程树继承**：父进程命中代理规则时，沿 `ParentPID` 链在 O(1) 预计算阶段自动继承给子进程（默认开启，可用 `--no-inherit-children` 关闭，或使用 `--match-tree` / `--exclude-tree` 精细控制）。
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
# 1. 查看所有 TCP/IP 网卡及其类型、IPv4、Metric、[default]/[auto] 标记（可选）
.\target\release\hairpin-proxy.exe --list-adapters

# 2. 零配置自动挂载活跃物理网卡 + 自动根据上游端口(1080)反查并排除代理进程防回环
.\target\release\hairpin-proxy.exe `
  --upstream 127.0.0.1:1080 `
  --match-exe "D:\EnvA\python.exe" `
  --match-exe "D:\WorkTools\**"

# 3. 按目录 + 进程树代理（IDE 及其所有子进程），同时叠加手动排除规则（如代理 GUI / 兄弟进程）
.\target\release\hairpin-proxy.exe `
  --upstream 127.0.0.1:1080 `
  --match-dir "D:\WorkTools" `
  --match-tree "C:\Dev\ide.exe" `
  --exclude-exe clash-verge.exe

# 4. 如需手动固定单张或多张网卡（支持序号、友好名称关键字或 GUID）
.\target\release\hairpin-proxy.exe `
  --adapter "WLAN" `
  --adapter "以太网" `
  --upstream 127.0.0.1:1080 `
  --match-exe curl.exe
```

### 3. 高并发短连接压测（2000+ conn/s）

仓库内置 [`scripts/stress_test.py`](scripts/stress_test.py)，可用于验证每秒 2000+ 短连接下的吞吐、延迟以及 `hairpin-proxy.exe` 内存/句柄稳定性：

```powershell
# 1. 启动 hairpin-proxy（默认自动挂载活跃物理网卡，分片数 8）
.\target\release\hairpin-proxy.exe --shards 8 --match-exe python.exe

# 2. 在另一终端运行 30 秒高并发短连接压测（目标需走物理网卡的非回环地址）
python scripts/stress_test.py --url http://<目标IP>:<端口>/ --concurrency 128 --duration 30 --monitor-proc hairpin-proxy.exe
```

## 演进路线

- [x] TCP L2/L3 发夹 NAT 核心改包、软件校验和与单元测试
- [x] WinpkFilter 批量收发循环、多物理网卡自动挂载/热切换、冲突检测与 RAII 恢复
- [x] Tokio 多端口分片监听 + 上游 SOCKS5 TCP CONNECT
- [x] L2 异步合并查表（Deferred + Coalesced `GetExtendedTcpTable` / `GetExtendedUdpTable`）
- [x] L3 ETW (`Microsoft-Windows-Kernel-Process`) 进程元数据缓存（`(PID, CreateTime)` 主键、符号链接展开、启动预计算与进程树继承）
- [x] 上游代理端口自动反查与动态排除（兼容 IPv4/IPv6 双栈监听与子进程树防回环，保留手动排除规则并集共存）
- [ ] UDP 透明发夹重定向与 SOCKS5 `UDP ASSOCIATE`
- [ ] WinpkFilter Fast I/O 共享内存通道 + 内核静态过滤表前置分流
- [ ] Named Pipe 控制面与独立 GUI/CLI 前端

## 许可证

代码采用 MIT License（注意：WinpkFilter 驱动本身受 NT KERNEL 独立授权条款约束，免费版仅限个人、学术与评估用途）。
