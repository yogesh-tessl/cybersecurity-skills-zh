# API 参考：SQLite 数据库取证

## SQLite 文件头部（前 100 字节）

| 偏移量 | 大小 | 描述 |
|--------|------|------|
| 0 | 16 | 魔数：`SQLite format 3\000` |
| 16 | 2 | 页面大小（512-65536；1 表示 65536） |
| 24 | 4 | 文件变更计数器 |
| 28 | 4 | 数据库页面数 |
| 32 | 4 | 第一个空闲列表主干页面 |
| 36 | 4 | 空闲列表总页面数 |
| 52 | 4 | 文本编码（1=UTF-8，2=UTF-16le，3=UTF-16be） |

## 页面类型

| 类型字节 | 描述 |
|----------|------|
| `0x02` | 索引内部节点（B 树） |
| `0x05` | 表内部节点（B 树） |
| `0x0A` | 索引叶节点（B 树） |
| `0x0D` | 表叶节点（B 树） |

## 时间戳解码器

| 格式 | 纪元 | 转换方式 |
|------|------|----------|
| Unix | 1970-01-01 | `datetime.utcfromtimestamp(val)` |
| Chrome/WebKit | 1601-01-01 | `(val / 1e6) - 11644473600` 秒（自 Unix 纪元） |
| Mac 绝对时间 | 2001-01-01 | `datetime(2001,1,1) + timedelta(seconds=val)` |
| Mozilla PRTime | 1970-01-01 | `val / 1e6` 秒（自 Unix 纪元） |

## 常见取证数据库

| 应用 | 文件 | 关键表 |
|------|------|--------|
| Chrome | `History` | `urls`, `visits`, `downloads` |
| Firefox | `places.sqlite` | `moz_places`, `moz_historyvisits` |
| WhatsApp | `msgstore.db` | `messages`, `chat_list` |
| iMessage | `sms.db` | `message`, `handle`, `chat` |
| Android SMS | `mmssms.db` | `sms`, `threads` |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `sqlite3` | 标准库 | 查询数据库表 |
| `struct` | 标准库 | 解析二进制头部和页面结构 |
| `os` / `pathlib` | 标准库 | 文件大小和路径操作 |

## 参考资料

- SQLite 文件格式：https://www.sqlite.org/fileformat2.html
- SQLite WAL 格式：https://www.sqlite.org/wal.html
- Belkasoft SQLite 分析：https://belkasoft.com/sqlite-analysis
- Sanderson Forensics SQLite：https://sqliteforensictoolkit.com/
