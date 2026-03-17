# API 参考：从受攻陷主机收集易失性证据

## RFC 3227 易失性顺序

| 优先级 | 来源 | 持久性 |
|--------|------|--------|
| 1 | CPU 寄存器、缓存 | 纳秒级 |
| 2 | 物理内存（RAM） | 断电即失 |
| 3 | 网络状态 | 秒到分钟 |
| 4 | 运行中的进程 | 分钟级 |
| 5 | 磁盘（文件系统） | 持久 |
| 6 | 远程日志/监控 | 持久 |
| 7 | 物理配置 | 持久 |
| 8 | 归档介质 | 长期 |

## 内存采集工具

| 工具 | 平台 | 命令 |
|------|------|------|
| AVML | Linux | `avml /path/to/output.lime` |
| WinPmem | Windows | `winpmem_mini_x64.exe output.raw` |
| LiME | Linux | `insmod lime.ko "path=/tmp/mem.lime format=lime"` |
| Magnet RAM Capture | Windows | 基于图形界面的采集 |

## Linux 采集命令

```bash
# 网络连接
ss -tunap > /evidence/netstat.txt

# 带树形结构的进程列表
ps auxwwf > /evidence/processes.txt

# 打开的文件
lsof -nP > /evidence/open_files.txt

# 网络配置
ip addr show > /evidence/ifconfig.txt
ip route show > /evidence/routes.txt
ip neigh show > /evidence/arp.txt

# 已登录用户
w > /evidence/users.txt
last -50 > /evidence/last_logins.txt

# Cron 作业
crontab -l > /evidence/crontab.txt
ls -la /etc/cron.d/ >> /evidence/crontab.txt
```

## Windows 采集命令

```cmd
:: 网络连接
netstat -anob > C:\evidence\netstat.txt

:: 进程列表
tasklist /V /FO CSV > C:\evidence\processes.csv
wmic process get ProcessId,Name,CommandLine /format:csv > C:\evidence\wmic_procs.csv

:: 网络配置
ipconfig /all > C:\evidence\ipconfig.txt
route print > C:\evidence\routes.txt
arp -a > C:\evidence\arp.txt

:: DNS 缓存
ipconfig /displaydns > C:\evidence\dns_cache.txt

:: 计划任务
schtasks /query /FO CSV /V > C:\evidence\schtasks.csv

:: 已登录用户
query user > C:\evidence\users.txt
```

## 证据完整性

```bash
# 对采集文件计算哈希
sha256sum /evidence/*.txt > /evidence/checksums.sha256

# 稍后验证
sha256sum -c /evidence/checksums.sha256
```
