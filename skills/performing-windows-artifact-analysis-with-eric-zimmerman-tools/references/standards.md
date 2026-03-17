# 标准与参考 — 使用 EZ 工具进行 Windows 取证分析（EZ Tools Windows Forensics）

## 行业标准

### NIST SP 800-86 — 集成取证技术指南
- 数字证据收集、检查和分析框架
- 定义取证采集和证据监管链程序
- EZ 工具符合 NIST 证据处理和分析指南

### ISO/IEC 27037 — 数字证据收集
- 识别、收集、采集和保存的国际标准
- KAPE 采集遵循 ISO 27037 采集方法论
- Timeline Explorer 输出支持符合 ISO 标准的报告

### SWGDE 计算机取证最佳实践
- 数字证据科学工作组（Scientific Working Group on Digital Evidence）指南
- 定义取证工具的验证要求
- EZ 工具经过社区驱动的验证测试

## 工具参考

### EZ 工具套件组成
| 工具 | 版本 | 用途 |
|------|---------|---------|
| KAPE | 1.3+ | 取证数据采集和处理编排 |
| MFTECmd | 1.2+ | NTFS 主文件表（MFT）解析器 |
| PECmd | 1.5+ | Windows 预取文件（Prefetch）解析器 |
| RECmd | 2.0+ | 支持批处理的注册表配置单元解析器 |
| EvtxECmd | 1.5+ | 带映射的 Windows 事件日志解析器 |
| LECmd | 1.5+ | LNK 快捷方式文件解析器 |
| JLECmd | 1.5+ | 跳转列表（Jump List）解析器 |
| SBECmd | 2.0+ | Shell 包（Shellbag）解析器 |
| Timeline Explorer | 2.0+ | CSV 分析与可视化 |
| Registry Explorer | 2.0+ | 图形化注册表配置单元查看器 |
| ShellBags Explorer | 2.0+ | 图形化 Shell 包查看器 |
| AmcacheParser | 1.5+ | Amcache.hve 解析器 |
| AppCompatCacheParser | 1.5+ | ShimCache 解析器 |
| WxTCmd | 1.0+ | Windows 时间线数据库解析器 |
| RBCmd | 1.5+ | 回收站取证数据解析器 |
| bstrings | 1.5+ | 二进制字符串提取 |

### SANS 培训课程
- FOR500：Windows 取证分析（Windows Forensic Analysis）
- FOR508：高级事件响应、威胁狩猎与数字取证（Advanced Incident Response, Threat Hunting, and Digital Forensics）
- FOR498：战场取证与数据采集（Battlefield Forensics & Data Acquisition）
- FOR610：恶意软件逆向工程（Reverse-Engineering Malware）

### MITRE ATT&CK 相关性
- T1070 — 指标删除：通过 MFT 分析检测时间戳篡改
- T1547 — 启动或登录自启动执行：注册表持久化检测
- T1053 — 计划任务/作业：任务调度程序取证数据分析
- T1059 — 命令和脚本解释器：预取文件执行证据
- T1021 — 远程服务：通过事件日志分析横向移动

## 官方资源
- Eric Zimmerman 的 GitHub：https://ericzimmerman.github.io/
- KAPE GitHub 目标/模块：https://github.com/EricZimmerman/KapeFiles
- EZ 工具变更日志：https://ericzimmerman.github.io/#!index.md
- SANS DFIR 博客：https://www.sans.org/blog/?focus-area=digital-forensics
