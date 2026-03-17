# API 参考：使用 Burp Suite 测试 XSS 漏洞

## Burp Suite Professional 组件

### 扫描器（Scanner）
- 主动扫描：自动测试参数中的 XSS
- 被动扫描：识别反射的输入和缺失的安全头
- 扫描配置：以 XSS 为重点的审计检查

### Repeater
- 发送单个请求进行手动 Payload 测试
- 在不同 Payload 变体间比较请求/响应对
- 测试字符编码行为

### Intruder
- Positions：标记可注入参数
- Payloads：加载 XSS 词表
- Grep-Match：标记包含 `alert(`、`onerror=`、`<script>` 的响应
- 攻击类型：Sniper（单参数）、Battering Ram（所有位置使用相同 Payload）

### DOM Invader
- 用于 DOM XSS 测试的内置浏览器扩展
- 金丝雀注入和接收点监控
- 来源到接收点的数据流追踪

## requests 库（辅助脚本）

### 反射检测
```python
canary = "xsscanary12345"
resp = requests.get(f"{url}?q={canary}")
if canary in resp.text:
    # 确定上下文并使用 Payload 进行模糊测试
```

### 字符编码测试
```python
resp = requests.get(f'{url}?q={quote("<>\"\'&/")}'
unencoded = [ch for ch in '<>"\'&/' if ch in resp.text]
```

## Burp XSS 扩展
| 扩展 | 用途 |
|------|------|
| Hackvertor | 高级 Payload 编码/转换 |
| XSS Validator | 在无头浏览器中确认 XSS 执行 |
| Reflector | 在代理中高亮显示反射参数 |
| Active Scan++ | 增强的主动扫描规则 |

## CSP 绕过技术
| 弱点 | 绕过方法 |
|------|---------|
| `unsafe-inline` | 直接 `<script>` 注入 |
| `unsafe-eval` | 使用 `eval()`、`setTimeout()` |
| 白名单 CDN | JSONP 回调或 Angular Gadget |
| 缺少 `base-uri` | `<base>` 标签劫持相对脚本 |

## 参考资料
- Burp Suite 文档: https://portswigger.net/burp/documentation
- PortSwigger XSS 实验: https://portswigger.net/web-security/cross-site-scripting
- DOM Invader: https://portswigger.net/burp/documentation/desktop/tools/dom-invader
- Dalfox（CLI 扫描器）: https://github.com/hahwul/dalfox
