# API 参考：使用 Burp Suite 拦截移动流量

## HAR（HTTP Archive）格式

### 结构
```json
{"log": {"entries": [{"request": {"method": "GET", "url": "https://...",
  "headers": [{"name": "Authorization", "value": "Bearer ..."}],
  "postData": {"text": "..."}},
  "response": {"status": 200, "headers": [...],
  "content": {"text": "..."}}}]}}
```

### 关键 HAR 字段
| 字段 | 描述 |
|------|------|
| `request.url` | 完整请求 URL |
| `request.method` | HTTP 方法 |
| `request.headers` | 请求头数组 |
| `request.postData.text` | POST 请求体内容 |
| `response.status` | HTTP 状态码 |
| `response.content.text` | 响应体 |

## 移动端 Burp Suite 代理配置
1. 设置代理监听器：`127.0.0.1:8080`
2. 配置设备 WiFi 代理为 Burp IP:8080
3. 安装 Burp CA：`http://burp/cert`
4. 导出流量为 HAR：Proxy > HTTP History > Save Items

## mitmproxy 替代方案
```bash
mitmproxy --mode regular --listen-port 8080
mitmdump -w output.flow --set flow_detail=3
# 转换为 HAR：
mitmproxy2har output.flow > capture.har
```

## 证书固定绕过
| 平台 | 工具 |
|------|------|
| Android | Frida + objection（`objection explore --startup-command 'android sslpinning disable'`）|
| iOS | SSL Kill Switch 2（Cydia）|

## 敏感数据模式
| 类型 | 正则表达式 |
|------|------------|
| 邮箱 | `[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}` |
| 信用卡 | `\b(?:4\d{3}|5[1-5]\d{2})\d{12}\b` |
| JWT | `eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+` |

## 参考资料
- Burp Suite：https://portswigger.net/burp/documentation
- HAR 规范：https://w3c.github.io/web-performance/specs/HAR/Overview.html
- mitmproxy：https://docs.mitmproxy.org/stable/
