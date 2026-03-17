# 工作流程 - 使用 Cartography 进行云资产清单

## 资产发现工作流程（Asset Discovery Workflow）
```
1. 部署 Neo4j → 设置图数据库
2. 配置凭据 → AWS/GCP/Azure 访问权限
3. 初始同步 → 运行 Cartography 填充图数据库
4. 查询分析 → 执行以安全为重点的 Cypher 查询
5. 攻击路径审查 → 识别并记录攻击路径（attack path）
6. 计划同步 → 自动化定期清单更新
7. 告警集成 → 对新的高风险关系发出通知
```

## 安全评估工作流程（Security Assessment Workflow）
```
1. 填充图数据库 → 运行完整 Cartography 同步
2. 公网暴露 → 查询面向互联网的资源
3. IAM 分析 → 识别过度授权的身份
4. 跨账户 → 映射信任关系
5. 网络路径 → 分析网络可达性
6. 报告 → 生成修复发现项报告
```
