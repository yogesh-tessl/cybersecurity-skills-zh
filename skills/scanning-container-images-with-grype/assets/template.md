# 容器镜像扫描策略模板

## 扫描策略配置

### 严重级别阈值

| 环境 | 阻断条件 | 告警条件 | 接受条件 |
|-------------|----------|----------|--------|
| 生产环境 | 严重、高 | 中 | 低、可忽略 |
| 预发布环境 | 严重 | 高、中 | 低、可忽略 |
| 开发环境 | 无 | 严重、高 | 中、低、可忽略 |

### 扫描触发条件

- [ ] 镜像构建时（CI 流水线）
- [ ] 镜像推送到仓库时
- [ ] 部署到生产环境前
- [ ] 已部署镜像的每周定期重扫
- [ ] 漏洞数据库更新时

### 镜像清单

| 镜像 | 仓库 | 标签策略 | 最后扫描 | 状态 |
|-------|----------|------------|--------------|--------|
| `app/frontend` | ghcr.io | 不可变摘要 | YYYY-MM-DD | 通过/失败 |
| `app/backend` | ghcr.io | 不可变摘要 | YYYY-MM-DD | 通过/失败 |
| `app/worker` | ghcr.io | 不可变摘要 | YYYY-MM-DD | 通过/失败 |

## Grype 配置模板

```yaml
# .grype.yaml - 放置于仓库根目录
check-for-app-update: false
fail-on-severity: "high"
output: "json"
scope: "squashed"
quiet: false

ignore:
  # 模板：在下方添加已接受的风险
  # - vulnerability: CVE-YYYY-NNNNN
  #   reason: "接受此风险的理由"
  #   expires: "YYYY-MM-DD"  # 风险接受的可选到期时间

db:
  auto-update: true
  cache-dir: "/tmp/grype-db"
  max-allowed-built-age: 120h

match:
  java:
    using-cpes: true
  python:
    using-cpes: true
  javascript:
    using-cpes: false
  stock:
    using-cpes: true
```

## 风险接受表单

### 漏洞风险接受

| 字段 | 值 |
|-------|-------|
| CVE ID | |
| 严重级别 | |
| 受影响软件包 | |
| 受影响镜像 | |
| 理由 | |
| 补偿控制 | |
| 批准人 | |
| 批准日期 | |
| 到期日期 | |

## 修复 SLA

| 严重级别 | 修复时限 | 上报对象 |
|----------|---------------------|------------|
| 严重 | 24 小时 | 安全负责人 + 工程副总裁 |
| 高 | 7 天 | 安全负责人 |
| 中 | 30 天 | 团队负责人 |
| 低 | 90 天 | 纳入待办跟踪 |
| 可忽略 | 尽力而为 | 无上报 |
