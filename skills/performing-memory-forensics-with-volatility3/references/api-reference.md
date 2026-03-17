# API 参考：使用 Volatility 3 执行内存取证

## Volatility 3 CLI

| 插件 | 描述 |
|------|------|
| `windows.info` | 操作系统版本、内核基址、系统时间 |
| `windows.pslist` | 通过 EPROCESS 链表列出进程 |
| `windows.pstree` | 带父子关系的进程树 |
| `windows.psscan` | 进程池扫描（可发现隐藏进程） |
| `windows.malfind` | 检测进程内存中的注入代码 |
| `windows.netscan` | 活动网络连接和监听端口 |
| `windows.cmdline` | 所有进程的命令行参数 |
| `windows.dlllist` | 每个进程加载的 DLL |
| `windows.hashdump` | 提取缓存的 NTLM 密码哈希 |
| `windows.lsadump` | 内存中的 LSA 机密 |
| `windows.svcscan` | Windows 服务枚举 |
| `windows.modules` | 已加载的内核模块 |
| `windows.modscan` | 内核模块池扫描（可发现隐藏模块） |
| `windows.registry.hivelist` | 列出内存中的注册表 hive |
| `windows.registry.printkey` | 打印特定注册表键值 |
| `yarascan` | 使用 YARA 规则扫描内存 |
| `windows.memmap` | 将进程内存转储到磁盘 |

## 常用参数

| 参数 | 描述 |
|------|------|
| `-f <file>` | 内存转储文件路径 |
| `--pid <pid>` | 按进程 ID 过滤 |
| `--dump` | 将匹配内容转储到文件 |
| `-o <dir>` | 转储文件的输出目录 |
| `--yara-file <file>` | 用于扫描的 YARA 规则文件 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 Volatility 3 CLI 命令 |
| `re` | 标准库 | 解析插件输出 |

## 参考资料

- Volatility 3: https://github.com/volatilityfoundation/volatility3
- 符号表: https://downloads.volatilityfoundation.org/volatility3/symbols/
- LiME: https://github.com/504ensicsLabs/LiME
- MemProcFS: https://github.com/ufrisk/MemProcFS
