# API 参考：Web 服务器日志入侵分析

## Combined Log Format（Apache/Nginx）
```
<ip> <ident> <authuser> [<date>] "<method> <uri> <proto>" <status> <size> "<referer>" "<user-agent>"
```

## Python re 模块 - 日志解析
```python
import re
pattern = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+) (?P<proto>[^"]*)" '
    r'(?P<status>\d+) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)
match = pattern.match(line)
data = match.groupdict()
```

## GeoIP2 Python 库
```python
import geoip2.database
reader = geoip2.database.Reader("GeoLite2-City.mmdb")
response = reader.city("8.8.8.8")
response.country.name       # "United States"
response.city.name           # "Mountain View"
response.location.latitude   # 37.386
response.location.longitude  # -122.0838
reader.close()
```

## 攻击签名类别
| 类型 | 示例模式 | 严重性 |
|------|----------------|----------|
| SQL 注入（SQLi） | `UNION SELECT`, `OR 1=1`, `SLEEP()` | 严重 |
| 本地文件包含（LFI） | `../../etc/passwd`, `php://filter` | 高 |
| 跨站脚本（XSS） | `<script>`, `onerror=`, `javascript:` | 高 |
| 扫描器 | User-Agent: nikto, sqlmap, gobuster | 中 |
| 暴力破解（Brute Force） | 同一 IP 向 /login 发送 >50 次 POST | 高 |

## 扫描器 User-Agent 签名
| 工具 | UA 模式 |
|------|-----------|
| Nikto | `Nikto/2.x` |
| sqlmap | `sqlmap/1.x` |
| DirBuster | `DirBuster-1.0` |
| Gobuster | `gobuster/3.x` |
| Wfuzz | `Wfuzz/3.x` |
