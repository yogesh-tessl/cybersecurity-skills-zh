# API 参考：分析 Linux 内核 Rootkit

## Volatility3 Linux 插件

```bash
# 检查 syscall 表中的 hook
vol -f memory.lime linux.check_syscall.Check_syscall

# 列出已加载的内核模块
vol -f memory.lime linux.lsmod.Lsmod

# 检测隐藏的内核模块
vol -f memory.lime linux.hidden_modules.Hidden_modules

# 检查 IDT 中的 hook
vol -f memory.lime linux.check_idt.Check_idt

# 列出进程（检测隐藏进程）
vol -f memory.lime linux.pslist.PsList
vol -f memory.lime linux.pstree.PsTree

# 检查被修改的 cred 结构
vol -f memory.lime linux.check_creds.Check_creds

# 网络连接
vol -f memory.lime linux.sockstat.Sockstat

# JSON 格式输出
vol -f memory.lime linux.check_syscall.Check_syscall -r json > syscalls.json
```

## 内存采集工具

| 工具 | 命令 | 使用场景 |
|------|---------|----------|
| LiME | `insmod lime.ko "path=/tmp/mem.lime format=lime"` | Linux 内核模块 |
| AVML | `avml /tmp/memory.raw` | Azure/云实例 |
| /proc/kcore | `dd if=/proc/kcore of=mem.raw` | 快速（部分）转储 |

## Volatility3 符号表（ISF）

```bash
# 从运行中的内核生成 ISF
vol -f memory.lime banners.Banners
# 从以下地址下载匹配的 ISF：
# https://github.com/volatilityfoundation/volatility3#symbol-tables
```

## rkhunter 命令

```bash
# 全系统扫描
rkhunter --check --skip-keypress --report-warnings-only

# 更新特征库
rkhunter --update

# 检查特定测试项
rkhunter --check --enable rootkits,trojans,os_specific

# 输出到日志文件
rkhunter --check --logfile /var/log/rkhunter.log
```

## 已知 Linux Rootkit 检测

| Rootkit | 技术 | Volatility 插件 |
|---------|-----------|-------------------|
| Diamorphine | 隐藏模块 + syscall hook | check_syscall, hidden_modules |
| Reptile | Syscall hook + 端口敲击 | check_syscall |
| KBeast | Syscall hook + /proc 隐藏 | check_syscall, hidden_modules |
| Adore-ng | VFS hook + 文件隐藏 | lsmod, check_syscall |
| Jynx2 | LD_PRELOAD 用户态 | pslist（父进程检查） |

## 交叉视图检测

```bash
# 比较 /proc/modules 与 /sys/module
diff <(cat /proc/modules | awk '{print $1}' | sort) \
     <(ls /sys/module/ | sort)

# 检查隐藏进程
diff <(ls /proc/ | grep -E '^[0-9]+$' | sort -n) \
     <(ps -eo pid --no-headers | sort -n)
```

### 参考资料

- Volatility3 Linux 插件：https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.html
- LiME：https://github.com/504ensicsLabs/LiME
- rkhunter：http://rkhunter.sourceforge.net/
- MITRE T1014 Rootkit：https://attack.mitre.org/techniques/T1014/
