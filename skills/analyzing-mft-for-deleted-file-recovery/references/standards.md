# 标准与参考资料：MFT 已删除文件恢复

## 标准

- NIST SP 800-86：将取证技术集成到事件响应的指南
- ISO/IEC 27037：数字证据识别、收集、采集和保存指南
- SWGDE 计算机取证最佳实践

## 关键技术参考

- NTFS 文档（Microsoft）：文件系统内部结构与 MFT 结构
- MFTECmd（Eric Zimmerman）：$MFT、$J、$LogFile、$Boot 的主要解析工具
- analyzeMFT（Python）：跨平台 MFT 开源解析器
- ntfstool（GitHub）：用于 NTFS 解析、MFT、BitLocker 和已删除文件的取证工具

## MITRE ATT&CK 映射

- T1070.004 - 指标清除：文件删除
- T1070.006 - 指标清除：时间戳篡改（Timestomping）
- T1485 - 数据销毁
- T1561 - 磁盘擦除

## NTFS 规范

- MFT 记录大小：1024 字节（默认）
- MFT 条目 0：$MFT（自引用）
- MFT 条目 1：$MFTMirr（前 4 个条目的镜像）
- MFT 条目 2：$LogFile（事务日志）
- MFT 条目 5：根目录
- MFT 条目 6：$Bitmap（簇分配位图）
- MFT 条目 8：$BadClus（坏簇列表）
- MFT 条目 11：$Extend（扩展元数据）
