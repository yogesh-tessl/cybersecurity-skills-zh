# AWS 凭据暴露检测 API 参考

## TruffleHog CLI

```bash
# 扫描本地 git 仓库
trufflehog git file:///path/to/repo --json

# 扫描 GitHub 组织
trufflehog github --org my-org --token $GITHUB_TOKEN --json

# 扫描 GitHub 仓库
trufflehog git https://github.com/org/repo.git --json

# 扫描文件系统（非 git）
trufflehog filesystem /path/to/dir --json

# 扫描 S3 存储桶
trufflehog s3 --bucket my-bucket --json

# 仅显示已验证的凭据
trufflehog git file:///repo --only-verified --json
```

## git-secrets CLI

```bash
# 在仓库中安装钩子
git secrets --install
git secrets --register-aws

# 扫描仓库历史
git secrets --scan-history

# 扫描特定文件
git secrets --scan /path/to/file

# 添加自定义模式
git secrets --add 'PRIVATE KEY'
git secrets --add-provider -- cat /path/to/patterns.txt
```

## AWS IAM CLI - 密钥管理

```bash
# 检查密钥最后使用时间
aws iam get-access-key-last-used --access-key-id AKIAXXXXXXXXXXXXXXXX

# 列出用户的访问密钥
aws iam list-access-keys --user-name jsmith

# 停用暴露的密钥
aws iam update-access-key --access-key-id AKIAXXXXXXXXXXXXXXXX \
  --user-name jsmith --status Inactive

# 删除密钥
aws iam delete-access-key --access-key-id AKIAXXXXXXXXXXXXXXXX \
  --user-name jsmith

# 创建新密钥（轮换后）
aws iam create-access-key --user-name jsmith
```

## AWS 访问密钥正则表达式模式

```
访问密钥 ID:  AKIA[A-Z0-9]{16}
临时密钥 ID:  ASIA[A-Z0-9]{16}
私密密钥:     [A-Za-z0-9/+=]{40}
```

## GuardDuty 凭据发现

| 发现类型 | 描述 |
|----------|------|
| `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` | 实例凭据在 AWS 外部使用 |
| `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` | 来自异常 IP 的控制台登录 |
| `Recon:IAMUser/MaliciousIPCaller.Custom` | 来自威胁情报 IP 的 API 调用 |

## AWS CloudTrail - 凭据滥用查询（Athena）

```sql
SELECT eventtime, useridentity.accesskeyid, sourceipaddress, eventname
FROM cloudtrail_logs
WHERE useridentity.accesskeyid = 'AKIAXXXXXXXXXXXXXXXX'
ORDER BY eventtime DESC
LIMIT 100;
```
