# 工作流程参考：使用 Snyk 进行软件成分分析（SCA）依赖扫描

## 依赖扫描流水线

```
代码推送 / PR
       │
       ▼
┌──────────────────┐
│ 安装依赖         │
│ (npm ci, pip     │
│  install, 等)    │
└──────┬───────────┘
       │
       ▼
┌──────────────────┐
│ Snyk Test        │──── 报告 JSON ───> 制品存储
│（漏洞扫描）      │
└──────┬───────────┘
       │
  ┌────┴────┐
  │         │
通过      失败 ──────> PR 评论（含漏洞详情）
  │                     │
  │                     ▼
  │              ┌──────────────┐
  │              │ Snyk Fix PR  │
  │              │（自动生成）  │
  │              └──────────────┘
  ▼
┌──────────────────┐
│ Snyk Monitor     │
│（持续监控）      │
└──────┬───────────┘
       │
       ▼
  持续告警（新披露漏洞）
```

## Snyk CLI 命令参考

### 扫描命令
```bash
# 基本漏洞测试
snyk test

# 按严重级别过滤
snyk test --severity-threshold=high

# 按漏洞利用成熟度过滤
snyk test --severity-threshold=high

# 测试指定清单文件
snyk test --file=package-lock.json

# 测试 monorepo 中的所有项目
snyk test --all-projects

# 排除开发依赖项进行测试
snyk test --production

# 输出为 JSON
snyk test --json --json-file-output=results.json

# 输出为 SARIF
snyk test --sarif --sarif-file-output=results.sarif
```

### 监控命令
```bash
# 监控项目以发现新漏洞
snyk monitor --project-name="my-app-prod"

# 监控特定分支
snyk monitor --target-reference=main

# 带标签监控
snyk monitor --project-tags=env=production,team=platform
```

### 修复命令
```bash
# 预览可用修复方案
snyk fix --dry-run

# 对直接依赖项应用修复
snyk fix

# 包括开发依赖项在内应用修复
snyk fix --dev
```

## 漏洞优先级矩阵

| 因素 | 权重 | 描述 |
|------|------|------|
| CVSS 评分 | 30% | 基础漏洞严重性 |
| 漏洞利用成熟度 | 25% | 成熟 > POC > 无已知漏洞利用 |
| 可达性 | 20% | 函数被调用 > 已导入 > 仅存在 |
| 修复可用性 | 15% | 可升级 > 补丁 > 无 |
| 依赖深度 | 10% | 直接依赖 > 传递依赖（1跳）> 深层传递依赖 |

## Snyk 集成选项

| 平台 | 集成方式 | 功能 |
|------|---------|------|
| GitHub | GitHub App | 自动扫描 PR、修复 PR、SARIF 上传 |
| GitLab | GitLab Integration | MR 评论、依赖扫描 |
| Jenkins | Snyk Plugin | 流水线步骤、HTML 报告 |
| Azure DevOps | Extension | 流水线任务、仪表板小部件 |
| Bitbucket | Bitbucket App | PR 检查、修复 PR |
| CLI | npm/binary | 本地扫描、CI/CD 集成 |

## 按漏洞类型的整改策略

### 直接依赖漏洞
1. 检查是否有可用升级：`snyk test --json | jq '.vulnerabilities[] | select(.isUpgradable)'`
2. 如可升级：运行 `snyk fix` 或手动升级
3. 验证升级是否存在破坏性变更
4. 如不可升级：检查补丁或通过 ignore 接受风险

### 传递依赖漏洞
1. 识别依赖链：`snyk test --json | jq '.vulnerabilities[].from'`
2. 检查升级直接依赖项是否能解决问题
3. 如不能：在包管理器中使用版本覆盖
4. npm：在 package.json 中使用 `overrides`
5. Maven：在 pom.xml 中使用 `dependencyManagement`
6. Gradle：在 build.gradle 中使用 `constraints`
7. Poetry：使用 `tool.poetry.extras` 或约束解析
