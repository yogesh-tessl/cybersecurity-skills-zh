# 标准与参考资料 - 狩猎 LOLBins（离地攻击二进制）

## MITRE ATT&CK 映射

### 主要技术
- **T1218 - 签名二进制代理执行（Signed Binary Proxy Execution）**：使用受信任的二进制文件代理执行恶意有效载荷
  - T1218.001 - 编译的 HTML 文件
  - T1218.002 - 控制面板
  - T1218.003 - CMSTP
  - T1218.004 - InstallUtil
  - T1218.005 - Mshta
  - T1218.007 - Msiexec
  - T1218.009 - Regsvcs/Regasm
  - T1218.010 - Regsvr32
  - T1218.011 - Rundll32
  - T1218.012 - Verclsid
  - T1218.013 - Mavinject
  - T1218.014 - MMC

### 辅助技术
- **T1197 - BITS 作业**：滥用后台智能传输服务（BITS）
- **T1140 - 解混淆/解码文件或信息**：certutil 解码操作
- **T1059.001 - PowerShell**：通过 PowerShell LOLBin 执行脚本
- **T1047 - Windows 管理规范（WMI）**：基于 WMIC 的执行
- **T1216 - 签名脚本代理执行**：受信任脚本执行（cscript、wscript）
- **T1127 - 可信开发工具代理执行**：MSBuild、dnx、rcsi

### 涵盖战术
- **TA0002 - 执行**：LOLBins 用于执行恶意代码
- **TA0005 - 防御规避**：通过受信任二进制文件绕过安全控制
- **TA0003 - 持久化**：部分 LOLBins 用于持久化执行

## LOLBAS 项目参考

LOLBAS（离地攻击二进制、脚本和库）项目维护了一个完整目录：
- 网站: https://lolbas-project.github.io/
- GitHub: https://github.com/LOLBAS-Project/LOLBAS

### 高优先级 LOLBins 狩猎目标

| 二进制文件 | ATT&CK ID | 功能 |
|--------|-----------|-------------|
| certutil.exe | T1140 | 下载、编码/解码、ADS |
| mshta.exe | T1218.005 | 执行 HTA/VBS、下载 |
| rundll32.exe | T1218.011 | 执行 DLL 导出、代理加载 |
| regsvr32.exe | T1218.010 | 远程执行 COM scriptlet |
| msiexec.exe | T1218.007 | 安装远程 MSI 包 |
| cmstp.exe | T1218.003 | 执行 INF SCT 文件 |
| wmic.exe | T1047 | 远程命令执行 |
| bitsadmin.exe | T1197 | 文件传输、持久化 |
| msbuild.exe | T1127.001 | 编译并执行内联任务 |
| installutil.exe | T1218.004 | 执行托管代码 |
| cscript.exe | T1059.005 | 脚本执行 |
| wscript.exe | T1059.005 | 脚本执行 |
| forfiles.exe | T1202 | 间接命令执行 |
| pcalua.exe | T1202 | 程序兼容性执行 |

## 威胁情报参考资料

- CISA Alert AA23-136A：Volt Typhoon 活动中的 LOLBin 滥用
- Symantec：定向攻击中的离地攻击技术
- Microsoft 威胁情报：国家级 LOLBin 攻击活动
- Red Canary 威胁检测报告：年度 LOLBin 检测趋势

## 检测数据源

| 数据源 | 事件 ID | 内容 |
|-------------|----------|---------|
| Sysmon | 1 | 带命令行的进程创建 |
| Sysmon | 3 | 来自 LOLBin 的网络连接 |
| Sysmon | 7 | 已加载映像（DLL 加载） |
| Sysmon | 11 | LOLBin 创建的文件 |
| Windows Security | 4688 | 进程创建（增强版） |
| Windows PowerShell | 4103, 4104 | 脚本块日志 |
| 防火墙/代理 | - | 来自 LOLBin 的出站连接 |
