# API 参考：使用 Cellebrite 执行移动设备取证

## 关键 SQLite 数据库

### Android
| 数据库 | 路径 | 内容 |
|--------|------|------|
| mmssms.db | `data/data/com.android.providers.telephony/databases/` | 短信/彩信消息 |
| calllog.db | `data/data/com.android.providers.contacts/databases/` | 通话记录 |
| contacts2.db | `data/data/com.android.providers.contacts/databases/` | 联系人 |
| msgstore.db | `data/data/com.whatsapp/databases/` | WhatsApp 消息 |
| History | `data/data/com.android.chrome/app_chrome/Default/` | Chrome 历史记录 |

### iOS
| 数据库 | 路径 | 内容 |
|--------|------|------|
| sms.db | `HomeDomain/Library/SMS/` | iMessage 和短信 |
| AddressBook.sqlitedb | `HomeDomain/Library/AddressBook/` | 联系人 |
| Safari/History.db | `HomeDomain/Library/Safari/` | Safari 浏览历史 |
| knowledgeC.db | `RootDomain/private/var/db/CoreDuet/Knowledge/` | 应用使用模式 |

## ADB 命令（Android）

| 命令 | 描述 |
|------|------|
| `adb devices` | 列出已连接设备 |
| `adb backup -apk -shared -all -f backup.ab` | 完整设备备份 |
| `adb pull /data/data/<pkg>/` | 提取应用数据（需要 root） |
| `adb shell pm list packages` | 列出已安装软件包 |

## libimobiledevice（iOS）

| 命令 | 描述 |
|------|------|
| `idevice_id -l` | 列出已连接的 iOS 设备 |
| `ideviceinfo -u <UDID>` | 获取设备信息 |
| `idevicebackup2 backup --full <dir>` | 创建完整 iOS 备份 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `sqlite3` | 标准库 | 解析移动应用 SQLite 数据库 |
| `csv` | 标准库 | 导出提取的数据 |
| `pathlib` | 标准库 | 遍历提取目录结构 |

## 参考资料

- ALEAPP: https://github.com/abrignoni/ALEAPP
- iLEAPP: https://github.com/abrignoni/iLEAPP
- libimobiledevice: https://libimobiledevice.org/
- Cellebrite UFED: https://cellebrite.com/en/ufed/
