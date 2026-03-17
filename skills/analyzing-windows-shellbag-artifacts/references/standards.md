# 标准参考 - ShellBag 取证

## 标准

- NIST SP 800-86：《取证技术整合指南》
- SWGDE《计算机取证最佳实践》

## 工具

- SBECmd（Eric Zimmerman）：命令行 ShellBag 解析器
- ShellBags Explorer（Eric Zimmerman）：图形化 ShellBag 查看器
- Registry Explorer（Eric Zimmerman）：注册表配置单元分析工具

## 注册表位置

- NTUSER.DAT：`Software\Microsoft\Windows\Shell\BagMRU` 和 `Bags`
- UsrClass.dat：`Local Settings\Software\Microsoft\Windows\Shell\BagMRU` 和 `Bags`

## MITRE ATT&CK

- T1083 - 文件与目录发现（File and Directory Discovery）
- T1005 - 本地系统数据采集（Data from Local System）
