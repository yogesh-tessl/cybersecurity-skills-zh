# API 参考：SOAP Web 服务安全测试

## WSDL 命名空间

| 前缀 | URI | 用途 |
|------|-----|------|
| `wsdl` | `http://schemas.xmlsoap.org/wsdl/` | WSDL 1.1 定义 |
| `soap` | `http://schemas.xmlsoap.org/wsdl/soap/` | SOAP 1.1 绑定 |
| `soap12` | `http://schemas.xmlsoap.org/wsdl/soap12/` | SOAP 1.2 绑定 |
| `xsd` | `http://www.w3.org/2001/XMLSchema` | XML Schema 类型 |
| `wsse` | `http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd` | WS-Security |

## SOAP 请求头

| 头 | 值 | 描述 |
|----|----|------|
| `Content-Type` | `text/xml; charset=utf-8` | SOAP 1.1 内容类型 |
| `Content-Type` | `application/soap+xml; charset=utf-8` | SOAP 1.2 内容类型 |
| `SOAPAction` | `"http://example.com/Operation"` | 目标操作 URI |

## 常见测试载荷

| 测试 | 类别 | 严重性 |
|------|------|--------|
| XXE 文件读取（`<!ENTITY xxe SYSTEM "file:///etc/passwd">`） | XML 注入 | 严重 |
| 十亿笑声（`<!ENTITY` 扩展） | DoS | 高危 |
| 参数中的 SQL 注入 | 注入 | 严重 |
| SOAPAction 头不匹配 | 授权绕过 | 高危 |
| 缺少 WS-Security 令牌 | 认证绕过 | 严重 |
| XPath 注入（`' or '1'='1`） | 注入 | 高危 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | 发送原始 SOAP HTTP 请求 |
| `lxml` | >=4.9 | 解析带命名空间支持的 WSDL/XML |
| `zeep` | >=4.2 | 带 WSDL 解析的完整 SOAP 客户端 |
| `suds-community` | >=1.1 | 替代 SOAP 客户端 |

## lxml 关键方法

| 方法 | 描述 |
|------|------|
| `etree.fromstring(xml_bytes)` | 从字节解析 XML |
| `root.find(xpath, namespaces)` | 查找单个元素 |
| `root.findall(xpath, namespaces)` | 查找所有匹配元素 |
| `element.get(attr)` | 获取属性值 |

## 参考资料

- OWASP SOAP 测试：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL
- PortSwigger XXE：https://portswigger.net/web-security/xxe
- zeep 文档：https://docs.python-zeep.org/en/master/
- WS-Security 规范：https://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0.pdf
