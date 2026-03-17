# API 参考：检测 CI/CD 中的供应链攻击

## GitHub Actions 工作流解析

```python
import yaml

with open(".github/workflows/ci.yml") as f:
    wf = yaml.safe_load(f)

# 关键字段
wf["permissions"]           # 工作流级别权限
wf["jobs"]["build"]["steps"] # 步骤列表
step["uses"]                # Action 引用（owner/repo@ref）
step["run"]                 # Shell 脚本
step["env"]                 # 环境变量
```

## 供应链风险模式

| 风险 | 模式 | 严重级别 |
|------|---------|----------|
| 未固定 Action | `uses: owner/action@main` | CRITICAL |
| 可变标签 | `uses: owner/action@v1` | MEDIUM |
| 脚本注入 | `run: echo ${{ github.event.issue.title }}` | CRITICAL |
| 写入权限 | `permissions: write-all` | HIGH |
| curl 管道 bash | `RUN curl \| bash` | HIGH |
| latest 镜像标签 | `FROM image:latest` | MEDIUM |

## 依赖混淆检查

```python
import requests
# 检查私有包名是否存在于公有注册表
resp = requests.get(f"https://registry.npmjs.org/{pkg}")
exists = resp.status_code == 200

resp = requests.get(f"https://pypi.org/pypi/{pkg}/json")
exists = resp.status_code == 200
```

## Action 固定到 SHA

```yaml
# 不推荐：可变引用
uses: actions/checkout@main
# 推荐：固定到提交 SHA
uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608
```

### 参考资料

- GitHub Actions 安全加固: https://docs.github.com/en/actions/security-guides
- StepSecurity: https://github.com/step-security/harden-runner
- 依赖混淆: https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610
