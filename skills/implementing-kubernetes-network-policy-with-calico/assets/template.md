# 网络策略设计模板

## 应用流量矩阵

| 源 | 目标 | 端口 | 协议 | 理由 |
|--------|-------------|------|----------|---------------|
| frontend | backend-api | 8080 | TCP | REST API 调用 |
| backend-api | postgres-db | 5432 | TCP | 数据库查询 |
| backend-api | redis-cache | 6379 | TCP | 会话缓存 |
| 所有 Pod | kube-dns | 53 | UDP/TCP | DNS 解析 |
| ingress-nginx | frontend | 80 | TCP | 外部流量 |
| prometheus | 所有 Pod | 9090 | TCP | 指标采集 |

## 命名空间策略检查清单

### 每个命名空间
- [ ] 已应用默认拒绝入站
- [ ] 已应用默认拒绝出站
- [ ] 已允许 DNS 出站
- [ ] 已按流量矩阵创建所需入站规则
- [ ] 已按流量矩阵创建所需出站规则
- [ ] 跨命名空间策略已记录
- [ ] 策略已通过连通性检查测试

### 集群级别（GlobalNetworkPolicy）
- [ ] 阻止外部访问非入口命名空间
- [ ] 允许监控命名空间抓取指标
- [ ] 允许 kube-system 健康检查
- [ ] 已准备紧急隔离策略

## 策略命名规范

```
{操作}-{源}-to-{目标}-{端口}
```

示例：
- `allow-frontend-to-backend-8080`
- `deny-external-to-database-5432`
- `allow-monitoring-to-all-9090`

## 紧急隔离策略

```yaml
# 立即隔离受损命名空间时应用此策略
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: emergency-isolate-NAMESPACE
spec:
  order: 1
  selector: "projectcalico.org/namespace == 'NAMESPACE'"
  types:
    - Ingress
    - Egress
  ingress:
    - action: Deny
  egress:
    - action: Deny
```

## 审查计划

| 审查类型 | 频率 | 负责人 |
|-------------|-----------|-------|
| 策略审计 | 每月 | 安全团队 |
| 流量验证 | 每次部署后 | DevOps |
| 合规检查 | 每季度 | GRC 团队 |
| 紧急演练 | 每半年 | 安全 + SRE |
