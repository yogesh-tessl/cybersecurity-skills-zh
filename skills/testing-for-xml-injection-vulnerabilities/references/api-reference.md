# API 参考：测试 XML 注入漏洞

## XXE Payload 类型

| Payload | 严重级别 | 描述 |
|---------|---------|------|
| 文件读取（Linux） | 严重 | `file:///etc/passwd` 实体包含 |
| 文件读取（Windows） | 严重 | `file:///c:/windows/win.ini` 实体 |
| 通过 HTTP 的 SSRF | 严重 | 实体获取内部元数据 URL |
| 参数实体 | 高危 | 通过 `%entity` 加载外部 DTD |
| 十亿笑 | 高危 | 递归实体扩展（DoS） |
| UTF-7 编码 | 高危 | 用于绕过 WAF 的编码技巧 |

## XPath 注入 Payload

| Payload | 用途 |
|---------|------|
| `' or '1'='1` | 基于布尔值的认证绕过 |
| `'] \| //user/password \| //foo['` | 通过 union 提取数据 |
| `1 or 1=1` | 数字上下文注入 |

## 检测指标

| 攻击类型 | 成功标志 |
|---------|---------|
| Linux 文件读取 | 响应正文中包含 `root:` |
| Windows 文件读取 | 响应中包含 `[fonts]` 或 `extensions` |
| SSRF 元数据 | 响应中包含 `ami-id` 或 `instance-id` |
| 十亿笑 | 响应时间超过 5 秒 |
| Content-Type 切换 | 预期 JSON 时接受了 XML |
| SVG XXE | 上传响应中包含 `root:` |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | 发送携带 XML Payload 的 HTTP POST 请求 |
| `json` | stdlib | 生成报告 |
| `pathlib` | stdlib | 输出目录管理 |

## 参考资料

- OWASP XXE 预防: https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- PortSwigger XXE: https://portswigger.net/web-security/xxe
- PayloadsAllTheThings XXE: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection
