# Rootkit 检测 API 参考

## Volatility 3 - Rootkit 分析插件

```bash
# 进程枚举——对比以发现隐藏进程
vol3 -f memory.dmp windows.pslist     # EPROCESS 链表（可被 Rootkit 操控）
vol3 -f memory.dmp windows.psscan     # 池标签扫描（具有 Rootkit 抵抗性）

# SSDT 钩挂检测
vol3 -f memory.dmp windows.ssdt

# 内核模块列表
vol3 -f memory.dmp windows.modules
vol3 -f memory.dmp windows.modscan    # 扫描隐藏模块

# 驱动 IRP 钩挂检测
vol3 -f memory.dmp windows.driverirp

# 回调枚举
vol3 -f memory.dmp windows.callbacks

# IDT（中断描述符表）检查
vol3 -f memory.dmp windows.idt

# 注入代码检测
vol3 -f memory.dmp windows.malfind
```

## 交叉视图检测方法

```
步骤 1：使用 pslist 枚举（遍历 EPROCESS ActiveProcessLinks）
步骤 2：使用 psscan 枚举（扫描物理内存中的池标签）
步骤 3：比较 PID 集合
步骤 4：存在于 psscan 但不在 pslist 中的 PID = 被 DKOM Rootkit 隐藏
```

## Linux Rootkit 检测工具

```bash
# rkhunter
rkhunter --update                       # 更新签名
rkhunter --check --skip-keypress        # 全量扫描
rkhunter --check --report-warnings-only # 仅显示警告

# chkrootkit
chkrootkit                              # 全量扫描
chkrootkit -q                           # 安静模式（仅显示已感染项）

# Unhide（进程和端口隐藏检测）
unhide proc     # 比较 /proc、ps、系统调用枚举
unhide sys      # 系统调用暴力枚举
unhide-tcp      # 隐藏的 TCP/UDP 端口
```

## Rootkit 类型

| 类型 | 隐藏位置 | 检测方法 |
|------|----------|----------|
| 用户态 | LD_PRELOAD、IAT 钩子 | 交叉视图、strace |
| 内核态 | DKOM、SSDT 钩子 | 内存取证 |
| Bootkit | MBR/VBR/UEFI | 固件完整性校验 |
| 虚拟机监控程序型 | 操作系统之下 | 时序分析 |

## DKOM（直接内核对象操控）

```
Rootkit 解链技术：
EPROCESS(prev).Flink -> EPROCESS(hidden).Flink  （跳过隐藏进程）
EPROCESS(next).Blink -> EPROCESS(hidden).Blink  （跳过隐藏进程）

进程从 pslist 中消失，但仍存在于物理内存中（psscan 可以发现）
```

## 内存获取

```bash
# Windows - WinPmem
winpmem_mini_x64.exe memdump.raw

# Linux - LiME
insmod lime.ko "path=/tmp/memory.lime format=lime"

# Linux - /proc/kcore
dd if=/proc/kcore of=/evidence/memory.raw bs=1M
```
