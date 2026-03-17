# API 参考：实施云 WAF 规则

## 库

### boto3 -- AWS WAFv2
- **安装**: `pip install boto3`
- **文档**: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/wafv2.html

### 关键方法

| 方法 | 描述 |
|------|------|
| `create_web_acl()` | 创建新的 Web ACL |
| `update_web_acl()` | 在 Web ACL 中添加/修改规则 |
| `get_web_acl()` | 获取 Web ACL 详情和规则 |
| `list_web_acls()` | 列出指定范围内的所有 Web ACL |
| `associate_web_acl()` | 将 ACL 关联到 ALB、API Gateway 或 CloudFront |
| `get_sampled_requests()` | 查看 WAF 请求采样数据 |
| `list_available_managed_rule_groups()` | 列出 AWS 托管规则集 |
| `create_ip_set()` | 创建 IP 允许列表/阻断列表 |
| `create_regex_pattern_set()` | 自定义正则表达式匹配模式 |

## AWS 托管规则组

| 名称 | 防护内容 |
|------|---------|
| `AWSManagedRulesCommonRuleSet` | OWASP 核心规则（XSS、LFI、RFI） |
| `AWSManagedRulesSQLiRuleSet` | SQL 注入 |
| `AWSManagedRulesKnownBadInputsRuleSet` | 已知漏洞利用模式 |
| `AWSManagedRulesLinuxRuleSet` | Linux LFI 模式 |
| `AWSManagedRulesBotControlRuleSet` | 机器人检测与管理 |
| `AWSManagedRulesATPRuleSet` | 账户接管防护 |
| `AWSManagedRulesAnonymousIpList` | VPN/代理/Tor 封锁 |

## 规则语句类型
- `ManagedRuleGroupStatement` -- AWS 或市场托管规则
- `RateBasedStatement` -- 按 IP 限速（100-20亿 请求/5分钟）
- `GeoMatchStatement` -- 基于国家的封锁
- `ByteMatchStatement` -- 自定义字符串/标头匹配
- `SqliMatchStatement` -- SQL 注入检测
- `XssMatchStatement` -- 跨站脚本检测
- `RegexPatternSetReferenceStatement` -- 自定义正则规则
- `IPSetReferenceStatement` -- IP 允许列表/阻断列表

## 规则动作
- `Allow` -- 允许请求通过
- `Block` -- 拒绝并返回 403
- `Count` -- 仅记录日志（用于规则测试）
- `CAPTCHA` -- 验证码挑战
- `Challenge` -- 静默浏览器挑战

## 外部参考
- AWS WAF 开发者指南: https://docs.aws.amazon.com/waf/latest/developerguide/
- 托管规则列表: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-list.html
- Azure WAF: https://learn.microsoft.com/en-us/azure/web-application-firewall/
- Cloudflare WAF: https://developers.cloudflare.com/waf/
