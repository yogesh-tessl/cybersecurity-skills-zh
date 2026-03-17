# 标准与参考资料 - LOLBins 威胁狩猎

## MITRE ATT&CK LOLBin 技术

| 技术编号 | 二进制文件 | 滥用模式 |
|-----------|--------|---------------|
| T1218.001 | Compiled HTML (hh.exe) | 从 CHM 文件执行有效载荷 |
| T1218.003 | CMSTP | UAC 绕过和代理执行 |
| T1218.005 | Mshta | 执行含脚本的 HTA 文件 |
| T1218.010 | Regsvr32 | Squiblydoo - 远程 SCT 执行 |
| T1218.011 | Rundll32 | 代理执行恶意 DLL |
| T1127.001 | MSBuild | 执行内联 C#/VB 任务 |
| T1197 | Bitsadmin | 通过 BITS 隐蔽下载文件 |
| T1140 | Certutil | 下载并解码文件 |
| T1059.001 | PowerShell | 脚本执行和下载摇篮 |
| T1059.005 | Wscript/Cscript | VBScript/JScript 执行 |
| T1047 | WMIC | 远程执行和 XSL 脚本执行 |
| T1053.005 | Schtasks | 创建计划任务用于持久化 |

## 威胁行为者使用频率 Top 8 LOLBins（CrowdStrike 研究）

| LOLBin | 常见滥用方式 | 检测优先级 |
|--------|-------------|-------------------|
| PowerShell.exe | 下载摇篮、编码命令、AMSI 绕过 | 严重 |
| Cmd.exe | 脚本执行、与其他 LOLBin 链式使用 | 严重 |
| Rundll32.exe | 从用户目录代理执行 DLL | 严重 |
| Certutil.exe | 文件下载（-urlcache）、解码（-decode） | 高 |
| Mshta.exe | 远程 HTA 执行、内联脚本 | 高 |
| Regsvr32.exe | SCT 执行（Squiblydoo）、COM 对象滥用 | 高 |
| MSBuild.exe | 内联任务执行，绕过 AppLocker | 高 |
| WMIC.exe | 远程进程创建、XSL 执行 | 中等 |

## 可疑父子进程关系

| 父进程 | 子 LOLBin | 指示含义 |
|---------------|-------------|-----------|
| winword.exe | mshta.exe | 武器化 Office 文档 |
| excel.exe | certutil.exe | 宏下载有效载荷 |
| outlook.exe | powershell.exe | 钓鱼有效载荷执行 |
| wmiprvse.exe | cmd.exe | 基于 WMI 的横向移动 |
| explorer.exe | regsvr32.exe | 用户触发的利用 |
| svchost.exe | msbuild.exe | 基于服务的代码执行 |
| w3wp.exe | cmd.exe | Web Shell 活动 |

## LOLBin 检测的 Sysmon 事件

| 事件 ID | 描述 | LOLBin 关联性 |
|----------|-------------|-----------------|
| 1 | 进程创建 | 主要检测 - 命令行和父进程 |
| 3 | 网络连接 | LOLBin 出站连接（下载/C2） |
| 7 | 已加载映像 | LOLBin 加载的 DLL |
| 11 | 已创建文件 | LOLBin 执行后落地的文件 |
| 15 | FileCreateStreamHash | 备用数据流创建 |
| 22 | DNS 查询 | LOLBin 进程的 DNS 解析 |
