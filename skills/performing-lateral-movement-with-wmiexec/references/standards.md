# 标准与参考 — 使用 WMIExec 进行横向移动（WMIExec Lateral Movement）

## MITRE ATT&CK 参考

| 技术 ID | 名称 | 战术 |
|-------------|------|--------|
| T1047 | Windows 管理规范（Windows Management Instrumentation） | 执行（Execution） |
| T1021.003 | 远程服务：DCOM（Remote Services: DCOM） | 横向移动（Lateral Movement） |
| T1550.002 | 使用替代认证材料：哈希传递（Use Alternate Authentication Material: Pass the Hash） | 横向移动（Lateral Movement） |
| T1059.001 | PowerShell | 执行（Execution） |
| T1570 | 横向工具传输（Lateral Tool Transfer） | 横向移动（Lateral Movement） |

## 工具

- Impacket wmiexec.py：https://github.com/fortra/impacket
- CrackMapExec：https://github.com/byt3bl33d3r/CrackMapExec
- SharpWMI：https://github.com/GhostPack/SharpWMI

## 检测资源

- Windows WMI 活动日志：Microsoft-Windows-WMI-Activity/Operational
- 事件 5857：WMI 提供程序已加载
- 事件 5860/5861：WMI 注册事件
- Sysmon 事件 19/20/21：WMI 过滤器/消费者/绑定创建
