# API 参考：浏览器历史制品提取 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| sqlite3 | 标准库 | 查询 Chrome/Firefox SQLite 数据库 |
| csv | 标准库 | 将结果导出为 CSV 格式 |

## CLI 用法

```bash
python scripts/agent.py \
  --chrome-dir "/mnt/evidence/Users/suspect/AppData/Local/Google/Chrome/User Data/Default" \
  --firefox-dir "/mnt/evidence/Users/suspect/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default" \
  --output-dir /cases/analysis/ \
  --output browser_report.json
```

## 函数说明

### `chrome_time_to_utc(chrome_ts) -> str`
将 Chrome/WebKit 时间戳（自 1601-01-01 起的微秒数）转换为 ISO-8601 UTC 字符串。

### `firefox_time_to_utc(ff_ts) -> str`
将 Firefox 时间戳（Unix 纪元的微秒数）转换为 ISO-8601 UTC 字符串。

### `extract_chrome_history(db_path, limit) -> list`
从 Chrome 的 `History` SQLite 数据库的 `urls` 表查询数据。返回 URL、标题、最后访问时间、访问次数。

### `extract_chrome_downloads(db_path, limit) -> list`
查询 `downloads` 表，获取文件路径、来源 URL、大小、时间戳和危险类型。

### `extract_chrome_cookies(db_path, limit) -> list`
查询 `cookies` 表。注意：Windows 上 cookie 值经过 DPAPI 加密。

### `extract_firefox_history(db_path, limit) -> list`
从 Firefox `places.sqlite` 查询 `moz_places` JOIN `moz_historyvisits`。

### `export_to_csv(data, output_path)`
将字典列表写入带表头的 CSV 文件。

### `generate_report(chrome_dir, firefox_dir, output_dir) -> dict`
协调从两个浏览器的提取过程并导出 CSV 文件。

## 浏览器数据库位置（Windows）

| 浏览器 | 路径 |
|--------|------|
| Chrome | `%LOCALAPPDATA%\Google\Chrome\User Data\Default\History` |
| Edge | `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\History` |
| Firefox | `%APPDATA%\Mozilla\Firefox\Profiles\*.default\places.sqlite` |

## 时间戳格式

| 浏览器 | 纪元 | 单位 |
|--------|------|------|
| Chrome/Edge | 1601-01-01 | 微秒 |
| Firefox | 1970-01-01 | 微秒 |
