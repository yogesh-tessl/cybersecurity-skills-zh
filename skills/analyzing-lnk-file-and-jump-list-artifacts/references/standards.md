# 标准——LNK 文件和 Jump List 取证

## 标准
- MS-SHLLINK：Shell Link 二进制文件格式（微软开放规范）
- NIST SP 800-86：取证技术集成指南
- SWGDE 计算机取证最佳实践

## 工具
- LECmd（Eric Zimmerman）：LNK 文件解析器
- JLECmd（Eric Zimmerman）：Jump List 解析器
- LnkParse3（Python）：跨平台 LNK 解析器
- Magnet AXIOM：支持 LNK/Jump List 的商业取证工具

## 关键制品位置
- 最近文件：%APPDATA%\Microsoft\Windows\Recent\
- AutomaticDestinations：%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\
- CustomDestinations：%APPDATA%\Microsoft\Windows\Recent\CustomDestinations\
- Office 最近文件：%APPDATA%\Microsoft\Office\Recent\

## MITRE ATT&CK 映射
- T1547.009——快捷方式修改
- T1204.002——用户执行：恶意文件
