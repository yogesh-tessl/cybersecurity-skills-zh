# 标准与参考 — SQLite 数据库取证（SQLite Database Forensics）

## 标准
- NIST SP 800-86：集成取证技术指南（Guide to Integrating Forensic Techniques）
- SQLite 文件格式规范：https://www.sqlite.org/fileformat2.html
- SWGDE 移动设备取证最佳实践（SWGDE Best Practices for Mobile Device Forensics）

## 工具
- DB Browser for SQLite：开源 GUI 编辑器
- sqlcipher：加密 SQLite 数据库处理
- Belkasoft Evidence Center：商业 SQLite 取证分析工具
- Exponent SQLite Explorer：支持时间戳自动检测的取证 SQLite 查看器
- FORC（SQLite 内容取证操作，Forensic Operations for Recognizing SQLite Content）：自动化 Android 数据提取

## 关键数据库位置
- Chrome 历史记录：%LOCALAPPDATA%\Google\Chrome\User Data\Default\History
- Firefox places.sqlite：%APPDATA%\Mozilla\Firefox\Profiles\*.default\places.sqlite
- Android 短信：/data/data/com.android.providers.telephony/databases/mmssms.db
- iOS 短信：/private/var/mobile/Library/SMS/sms.db
- WhatsApp：/data/data/com.whatsapp/databases/msgstore.db
