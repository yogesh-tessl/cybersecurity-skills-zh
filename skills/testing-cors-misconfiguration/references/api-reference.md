# API 参考：测试 CORS 错误配置

## requests 库

### CORS 测试核心方法
```python
# 测试来源反射
resp = requests.get(url, headers={"Origin": "https://evil.com"})

# 测试预检请求
resp = requests.options(url, headers={
    "Origin": "https://evil.com",
    "Access-Control-Request-Method": "PUT",
    "Access-Control-Request-Headers": "Authorization"
})
```

## CORS 响应头部
| 头部 | 描述 |
|--------|-------------|
| `Access-Control-Allow-Origin` | 指定允许的来源 |
| `Access-Control-Allow-Credentials` | 是否发送 Cookie/认证头部 |
| `Access-Control-Allow-Methods` | 跨源允许的 HTTP 方法 |
| `Access-Control-Allow-Headers` | 允许的请求头部 |
| `Access-Control-Expose-Headers` | JavaScript 可访问的响应头部 |
| `Access-Control-Max-Age` | 预检缓存时长（秒） |

## 漏洞模式
| 模式 | 严重性 | 描述 |
|---------|----------|-------------|
| 来源反射 + credentials | 严重 | 任意网站可读取已认证响应 |
| null 来源 + credentials | 高危 | 可通过沙箱 iframe 利用 |
| 通配符 + credentials | 严重 | 规范不允许但部分服务器存在配置错误 |
| 子域通配符信任 | 中危 | 子域上的 XSS 可实现 CORS 滥用 |
| 正则绕过 | 高危 | 前缀/后缀匹配允许攻击者域名 |
| 信任内网来源 | 中危 | 生产环境接受 localhost/10.x |

## 测试清单
1. 发送 `Origin: https://evil.com` — 检查是否在 ACAO 中被反射
2. 发送 `Origin: null` — 检查是否接受 null 来源
3. 测试目标域名的子域变体
4. 测试前缀/后缀绕过：`target.com.evil.com`
5. 测试协议降级：使用 `http://` 代替 `https://`
6. 检查预检 Max-Age（>86400 为过长）
7. 验证通配符 `*` 未与 credentials 组合使用

## 参考资料
- MDN CORS：https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS
- PortSwigger CORS：https://portswigger.net/web-security/cors
- OWASP CORS 测试：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing
