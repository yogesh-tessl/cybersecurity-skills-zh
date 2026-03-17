# API 参考：WAF 绕过测试

## 编码绕过技术

| 技术 | 示例 | 描述 |
|-----------|---------|-------------|
| URL 编码 | `%3Cscript%3E` | 单次 URL 编码 |
| 双重编码 | `%253Cscript%253E` | 双重 URL 编码 |
| Unicode/全角字符 | `\uff1cscript\uff1e` | Unicode 替换 |
| HTML 实体 | `&#x3c;script&#x3e;` | 十六进制 HTML 实体 |
| 空字节 | `%00` 插入 | 终止字符串解析 |
| 制表符/换行符 | `scr\tipt` | 插入空白字符 |

## SQLi WAF 绕过技术

| 技术 | 载荷模式 |
|-----------|----------------|
| 内联注释 | `1'/**/OR/**/1=1--` |
| 版本注释 | `1'/*!50000OR*/1=1--` |
| 大小写变体 | `1' oR 1=1--` |
| 十六进制编码 | `0x313d31` |
| 缓冲区溢出 | 载荷前加超长填充 |
| Content-Type 切换 | 以 `application/json` 发送 |

## HTTP 方法绕过

| 方法 | WAF 行为 |
|--------|-------------|
| GET/POST | 通常被检查 |
| PUT/PATCH/DELETE | 通常不被检查 |
| OPTIONS | 一般绕过规则 |

## WAF 检测标识

| 响应 | 含义 |
|----------|---------|
| 403 Forbidden | 请求被 WAF 拦截 |
| 406 Not Acceptable | 内容被拒绝 |
| 429 Too Many Requests | 触发速率限制 |
| 自定义错误页面 | WAF 厂商特定拦截页 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `requests` | >=2.28 | 发送 HTTP 请求 |
| `urllib.parse` | 标准库 | URL 编码/双重编码 |

## 参考资料

- OWASP WAF Bypass：https://owasp.org/www-community/attacks/WAF_Bypass
- PortSwigger WAF Bypass：https://portswigger.net/web-security/essential-skills/obfuscating-attacks-using-encodings
- PayloadsAllTheThings WAF：https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/WAF%20Bypass
