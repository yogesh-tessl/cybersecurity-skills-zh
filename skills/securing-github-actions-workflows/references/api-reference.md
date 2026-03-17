# API 参考：加固 GitHub Actions 工作流

## 安全检查

| 检查项 | 风险 | 严重性 |
|--------|------|--------|
| 未固定的 action（可变标签） | 通过标签覆盖的供应链攻击 | 中危 |
| 缺少权限块 | 继承过于宽泛的默认权限 | 中危 |
| write-all 权限 | 令牌权限范围过大 | 高危 |
| run 步骤中的脚本注入 | 通过 PR 标题/正文执行代码 | 高危 |
| pull_request_target 触发器 | Fork 代码以基础仓库权限运行 | 高危 |
| 工作流日志中的机密 | 凭据泄露 | 严重 |

## 危险表达式上下文

| 上下文 | 风险 |
|--------|------|
| `github.event.pull_request.title` | 攻击者控制的 PR 标题 |
| `github.event.pull_request.body` | 攻击者控制的 PR 正文 |
| `github.event.issue.title` | 攻击者控制的 Issue 标题 |
| `github.event.comment.body` | 攻击者控制的评论内容 |
| `github.head_ref` | 攻击者控制的分支名称 |

## SHA 固定格式

| 格式 | 安全性 |
|------|--------|
| `actions/checkout@v4` | 不安全 - 可变标签 |
| `actions/checkout@b4ffde65f...` | 安全 - 不可变 SHA |

## 权限范围

| 范围 | 值 |
|------|----|
| contents | read、write |
| actions | read、write |
| deployments | read、write |
| id-token | write（用于 OIDC） |
| security-events | write |
| pull-requests | read、write |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `yaml` | PyYAML >=6.0 | 解析工作流 YAML |
| `re` | 标准库 | 模式匹配 |
| `json` | 标准库 | 报告输出 |
| `pathlib` | 标准库 | 文件发现 |

## 参考资料

- GitHub Actions 安全加固: https://docs.github.com/en/actions/security-guides
- StepSecurity Harden Runner: https://github.com/step-security/harden-runner
- actionlint: https://github.com/rhysd/actionlint
