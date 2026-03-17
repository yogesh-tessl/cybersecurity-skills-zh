# Volatility3 内存取证（Memory Forensics）标准

## 恶意软件分析关键插件
| 插件 | 用途 |
|--------|---------|
| windows.malfind | 检测注入代码（RWX 区域） |
| windows.psscan | 查找隐藏/已断链的进程 |
| windows.pslist | 从 EPROCESS 列出活动进程 |
| windows.netscan | 网络连接与监听器 |
| windows.dlllist | 每个进程加载的 DLL |
| windows.handles | 打开的句柄（文件、注册表、互斥体） |
| windows.cmdline | 命令行参数 |
| windows.svcscan | Windows 服务 |
| windows.yarascan | 在内存中执行 YARA 规则扫描 |
| windows.registry.hivelist | 内存中的注册表配置单元 |
| windows.hashdump | 提取密码哈希 |

## 内存采集格式
| 格式 | 工具 | 扩展名 |
|--------|------|-----------|
| 原始格式（Raw） | WinPmem, FTK Imager | .raw, .bin |
| 崩溃转储（Crash dump） | Windows | .dmp |
| VMware | VMware | .vmem |
| LiME | LiME | .lime |
| 休眠文件（Hibernation） | Windows | hiberfil.sys |

## 参考资料
- [Volatility3 文档](https://volatility3.readthedocs.io/)
- [Volatility 插件开发](https://volatility3.readthedocs.io/en/latest/development.html)
