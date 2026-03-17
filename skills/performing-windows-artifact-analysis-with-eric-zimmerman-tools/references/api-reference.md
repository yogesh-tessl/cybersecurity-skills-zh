# API 参考：使用 Eric Zimmerman 工具进行 Windows 制品分析

## EZ Tools 套件

| 工具 | 制品 | 描述 |
|------|------|------|
| `MFTECmd.exe` | $MFT | 解析主文件表（Master File Table） |
| `PECmd.exe` | Prefetch | 解析预取文件以获取执行历史 |
| `LECmd.exe` | LNK | 解析快捷方式文件 |
| `JLECmd.exe` | Jump Lists | 解析自动/自定义跳转列表 |
| `SBECmd.exe` | ShellBags | 从注册表解析文件夹访问历史 |
| `AmcacheParser.exe` | Amcache | 解析应用程序执行证据 |
| `AppCompatCacheParser.exe` | Shimcache | 解析应用程序兼容性缓存 |
| `EvtxECmd.exe` | EVTX | 解析 Windows 事件日志 |
| `RECmd.exe` | Registry | 解析注册表 hive |

## 常用 CLI 标志

| 标志 | 描述 |
|------|------|
| `-f <file>` | 输入文件路径 |
| `-d <directory>` | 输入目录 |
| `--csv <dir>` | CSV 输出目录 |
| `--csvf <file>` | CSV 输出文件名 |
| `--json <dir>` | JSON 输出目录 |
| `--body <dir>` | 时间线 bodyfile 输出目录 |

## 关键制品及位置

| 制品 | 路径 | 证据价值 |
|------|------|----------|
| $MFT | `C:\$MFT` | 文件创建/修改/访问 |
| Prefetch | `C:\Windows\Prefetch\` | 带时间戳的程序执行记录 |
| LNK 文件 | `%APPDATA%\Microsoft\Windows\Recent\` | 最近访问的文件 |
| 跳转列表 | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\` | 每个应用的最近文件 |
| ShellBags | NTUSER.DAT, UsrClass.dat | 文件夹浏览历史 |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | 应用程序执行记录 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 EZ Tools |
| `csv` | 标准库 | 解析 CSV 输出 |
| `json` | 标准库 | 生成报告 |

## 参考资料

- Eric Zimmerman 工具：https://ericzimmerman.github.io/
- SANS Windows 取证分析海报：https://www.sans.org/posters/windows-forensic-analysis/
- EZ Tools GitHub：https://github.com/EricZimmerman
