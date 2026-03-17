# API 参考：Volatility 3 内存取证

## 核心语法
```bash
vol3 -f <memory_dump> <plugin> [options]
vol3 -f memory.dmp --help          # 列出所有插件
vol3 -f memory.dmp <plugin> --help # 插件特定帮助
```

## Windows 插件

### 进程分析
| 插件 | 用途 |
|--------|---------|
| `windows.pslist` | 列出活动进程 |
| `windows.pstree` | 进程树（父子关系） |
| `windows.psscan` | 池标签扫描（查找隐藏进程） |
| `windows.cmdline` | 进程命令行参数 |
| `windows.envars` | 进程环境变量 |
| `windows.handles` | 进程句柄表 |

### 代码注入检测
| 插件 | 用途 |
|--------|---------|
| `windows.malfind` | 检测注入代码（RWX 内存 + PE 头部） |
| `windows.hollowfind` | 检测进程空洞化 |
| `windows.dlllist` | 列出每个进程加载的 DLL |
| `windows.ldrmodules` | 检测未链接的 DLL |

### 网络
| 插件 | 用途 |
|--------|---------|
| `windows.netscan` | 列出网络连接和监听端口 |
| `windows.netstat` | 网络连接（旧版 Windows） |

### 内核 / Rootkit
| 插件 | 用途 |
|--------|---------|
| `windows.ssdt` | 系统服务描述符表钩子 |
| `windows.callbacks` | 内核回调注册 |
| `windows.driverscan` | 扫描驱动程序对象 |
| `windows.modules` | 加载的内核模块 |
| `windows.idt` | 中断描述符表 |

### 凭据
| 插件 | 用途 |
|--------|---------|
| `windows.hashdump` | 转储 SAM 密码哈希值 |
| `windows.cachedump` | 转储缓存的域凭据 |
| `windows.lsadump` | 转储 LSA 机密 |

### 注册表
| 插件 | 用途 |
|--------|---------|
| `windows.registry.printkey` | 打印注册表键值 |
| `windows.registry.hivelist` | 列出注册表 Hive |
| `windows.registry.certificates` | 提取证书 |

### 文件系统
| 插件 | 用途 |
|--------|---------|
| `windows.filescan` | 扫描文件对象 |
| `windows.dumpfiles` | 从内存提取文件 |
| `windows.memmap` | 转储进程内存 |

### YARA 扫描
```bash
vol3 -f memory.dmp yarascan.YaraScan --yara-file rules.yar
vol3 -f memory.dmp yarascan.YaraScan --yara-file rules.yar --pid 2184
vol3 -f memory.dmp yarascan.YaraScan --yara-rules "rule Test { strings: $s = \"cmd.exe\" condition: $s }"
```

### 时间线
```bash
vol3 -f memory.dmp timeliner.Timeliner --output-file timeline.csv
```

## 输出选项
```bash
vol3 -f memory.dmp windows.pslist --output csv > processes.csv
vol3 -f memory.dmp windows.pslist --output json > processes.json
vol3 -f memory.dmp windows.malfind --dump --pid 2184
```

## 内存获取工具

| 工具 | 平台 | 命令 |
|------|----------|---------|
| WinPmem | Windows | `winpmem_mini_x64.exe memdump.raw` |
| DumpIt | Windows | `DumpIt.exe`（交互式） |
| LiME | Linux | `insmod lime.ko "path=/tmp/mem.lime format=lime"` |
| AVML | Linux | `avml /tmp/memory.lime` |

## 符号表
```bash
# 下载符号包
# https://downloads.volatilityfoundation.org/volatility3/symbols/
# 放置于：volatility3/symbols/
```
