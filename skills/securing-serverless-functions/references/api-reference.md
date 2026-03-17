# API 参考：无服务器函数安全加固

## boto3 Lambda 客户端

### 安装
```bash
pip install boto3
```

### 关键方法
| 方法 | 描述 |
|------|------|
| `list_functions()` | 列出所有函数及其配置详情 |
| `get_function_configuration()` | 获取函数配置（角色、环境变量、KMS） |
| `get_function_url_config()` | 获取函数 URL 及其认证类型 |
| `get_function_concurrency()` | 获取预留并发设置 |
| `update_function_configuration()` | 更新 KMS 密钥、日志配置、VPC 配置 |
| `create_function_url_config()` | 创建带认证类型的函数 URL |

### 函数配置字段
| 字段 | 安全相关性 |
|------|-----------|
| `Role` | 执行角色 ARN（检查是否遵循最小权限） |
| `Environment.Variables` | 可能包含硬编码密钥 |
| `KMSKeyArn` | 用于环境变量加密的客户托管 KMS 密钥 |
| `VpcConfig` | VPC 子网和安全组配置 |
| `Timeout` | 最大执行时间（1-900 秒） |
| `Runtime` | 语言运行时（检查是否为 EOL 版本） |
| `Layers` | 共享代码层（需独立扫描） |

### 函数 URL 认证类型
| 值 | 描述 |
|----|------|
| `AWS_IAM` | 需要 IAM 认证（安全） |
| `NONE` | 无需认证（对敏感函数不安全） |

## boto3 IAM 客户端（角色检查）
| 方法 | 描述 |
|------|------|
| `list_attached_role_policies()` | 检查是否存在过度宽泛的托管策略 |
| `get_role_policy()` | 检查内联策略中的通配符 |
| `get_role()` | 检查信任策略和权限边界 |

## GuardDuty Lambda 保护
```python
gd = boto3.client("guardduty")
gd.update_detector(
    DetectorId="<id>",
    Features=[{"Name": "LAMBDA_NETWORK_ACTIVITY_LOGS", "Status": "ENABLED"}]
)
```

## 参考资料
- Lambda 安全最佳实践: https://docs.aws.amazon.com/lambda/latest/dg/lambda-security.html
- Lambda 函数 URL: https://docs.aws.amazon.com/lambda/latest/dg/lambda-urls.html
- GuardDuty Lambda 保护: https://docs.aws.amazon.com/guardduty/latest/ug/lambda-protection.html
