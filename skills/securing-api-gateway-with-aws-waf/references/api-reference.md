# API 参考：使用 AWS WAF 保护 API Gateway

## boto3 WAFv2 客户端

### 安装
```bash
pip install boto3
```

### 客户端初始化
```python
client = boto3.client("wafv2", region_name="us-east-1")
```

### 关键方法

| 方法 | 描述 |
|--------|-------------|
| `create_web_acl()` | 创建包含规则和默认操作的新 Web ACL |
| `update_web_acl()` | 修改规则，需要 `LockToken` 进行乐观并发控制 |
| `get_web_acl()` | 获取完整的 Web ACL 配置和锁令牌 |
| `list_web_acls()` | 列出某个范围内的所有 Web ACL（REGIONAL 或 CLOUDFRONT） |
| `associate_web_acl()` | 将 Web ACL 附加到 API Gateway、ALB 或 AppSync |
| `get_sampled_requests()` | 获取特定规则指标的采样请求 |
| `get_rate_based_statement_managed_keys()` | 获取当前被速率限制的 IP |
| `put_logging_configuration()` | 配置 WAF 日志记录到 Firehose/S3 |
| `list_resources_for_web_acl()` | 列出与 Web ACL 关联的资源 |

### 托管规则组
| 规则组 | 防护内容 |
|-----------|------------|
| `AWSManagedRulesCommonRuleSet` | OWASP Top 10 常见攻击 |
| `AWSManagedRulesSQLiRuleSet` | SQL 注入模式 |
| `AWSManagedRulesKnownBadInputsRuleSet` | 已知恶意请求模式 |
| `AWSManagedRulesAmazonIpReputationList` | 恶意 IP 封锁 |
| `AWSManagedRulesBotControlRuleSet` | 机器人检测和管理 |

### 基于速率规则参数
| 参数 | 类型 | 描述 |
|-----------|------|-------------|
| `Limit` | int | 5 分钟窗口内的最大请求数（最小值: 100） |
| `AggregateKeyType` | str | `IP` 或 `FORWARDED_IP` |
| `ScopeDownStatement` | dict | 可选的速率限制范围过滤条件 |

### CloudWatch 指标（命名空间: AWS/WAFV2）
| 指标 | 描述 |
|--------|-------------|
| `AllowedRequests` | WAF 允许的请求数 |
| `BlockedRequests` | WAF 阻止的请求数 |
| `CountedRequests` | 计数模式匹配的请求数 |
| `PassedRequests` | 未匹配任何规则的请求数 |

## 参考资料
- boto3 WAFv2 文档: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/wafv2.html
- AWS WAF 开发者指南: https://docs.aws.amazon.com/waf/latest/developerguide/
- AWS 托管规则列表: https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-list.html
