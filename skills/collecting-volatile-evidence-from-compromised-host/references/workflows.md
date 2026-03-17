# 从受入侵主机收集易失性证据 - 详细工作流程

## 按易失性顺序收集序列

### 优先级 1：内存（最易失性）- 最先收集
1. 连接带有内存采集工具的取证 USB
2. 从 USB 运行内存转储工具（不得从受入侵磁盘运行）
3. 将内存镜像保存到外部存储
4. 记录开始时间、结束时间和内存大小
5. 立即生成内存镜像的 SHA256 哈希
6. 记录采集过程中的任何错误

### 优先级 2：网络状态
1. 捕获所有活跃 TCP/UDP 连接及其进程 ID
2. 捕获 ARP 缓存（IP 到 MAC 地址的映射）
3. 捕获 DNS 解析器缓存
4. 捕获路由表
5. 捕获活跃防火墙规则
6. 捕获监听端口及关联进程
7. 对所有网络证据文件计算哈希

### 优先级 3：运行进程
1. 列出所有进程及其完整命令行
2. 列出父子进程关系（进程树）
3. 列出每个进程加载的所有模块/DLL
4. 列出每个进程打开的所有文件句柄
5. 列出每个 PID 的进程网络连接
6. 捕获进程创建时间戳
7. 对所有进程证据文件计算哈希

### 优先级 4：用户会话
1. 列出所有当前登录用户
2. 列出活跃远程会话（RDP、SSH、SMB）
3. 列出已映射网络驱动器
4. 捕获最近的认证事件
5. 列出活跃令牌和会话密钥（如可访问）

### 优先级 5：系统配置
1. 捕获系统时间和 UTC 偏移量
2. 导出自启动/持久化位置（注册表 Run 键、crontab）
3. 列出所有服务及其状态
4. 捕获环境变量
5. 列出已安装软件
6. 导出相关事件日志条目

### 优先级 6：临时/缓存数据
1. 捕获浏览器历史和缓存（如相关）
2. 捕获剪贴板内容（如可访问）
3. 捕获临时目录内容
4. 捕获最近文件列表
5. 捕获预取（Prefetch）文件（Windows）

## 平台专项收集程序

### Windows 收集检查清单
```
[ ] 内存：WinPmem/Magnet RAM Capture
[ ] 进程：tasklist /V, wmic process, Get-Process
[ ] 网络：netstat -anob, Get-NetTCPConnection
[ ] 用户：query user, net session
[ ] 注册表：Run 键、Services、Startup
[ ] 服务：sc queryex, Get-Service
[ ] 计划任务：schtasks /query
[ ] DNS 缓存：ipconfig /displaydns
[ ] ARP：arp -a
[ ] 防火墙：netsh advfirewall
[ ] 事件日志：wevtutil (Security, System, Application)
[ ] Prefetch：%SystemRoot%\Prefetch\*
[ ] 时间：w32tm /query /status
```

### Linux 收集检查清单
```
[ ] 内存：LiME 内核模块 或 /proc/kcore
[ ] 进程：ps auxwwf, /proc/*/cmdline, /proc/*/maps
[ ] 网络：ss -tulnp, /proc/net/tcp, /proc/net/udp
[ ] 用户：who, w, last
[ ] Cron：crontab -l, /etc/cron.*
[ ] 服务：systemctl list-units
[ ] DNS：systemd-resolve, /etc/resolv.conf
[ ] ARP：ip neigh
[ ] 防火墙：iptables -L -n -v, nftables
[ ] 日志：/var/log/auth.log, /var/log/syslog
[ ] 打开文件：lsof
[ ] 时间：timedatectl
[ ] 已加载模块：lsmod
```

## 证据完整性程序

### 哈希协议
1. 每个收集的文件创建后立即计算哈希
2. 使用 SHA256（最低要求）- 法律案件优先使用 SHA512
3. 将哈希清单存储在单独文件中
4. 传输前后均需验证哈希
5. 在监管链文档中包含哈希值

### 监管链（Chain of Custody）要求
1. 记录每项证据的收集人
2. 记录确切收集时间（UTC）
3. 记录收集方法和工具版本
4. 记录任何证据转移
5. 记录存储位置和访问控制
6. 记录对副本（而非原件）执行的任何分析

## 常见错误提示
1. 从受入侵系统磁盘运行工具
2. 忘记立即对证据计算哈希
3. 未记录系统时间与 UTC 的偏差
4. 在受入侵系统上安装收集工具
5. 在内存收集前重启系统
6. 浏览文件系统时修改了文件时间戳
7. 未实时记录收集步骤
8. 在未获适当授权的情况下收集证据
