# 工作流程 - GCP 二进制授权（Binary Authorization）

## 证明流水线（Attestation Pipeline）
```
1. 开发者推送代码
2. Cloud Build 触发容器构建
3. 对构建好的镜像执行漏洞扫描
4. 若扫描通过 → 创建加密证明（cryptographic attestation）
5. 将已证明的镜像推送到镜像仓库
6. GKE 在部署时验证证明
7. 持续验证（continuous validation）监控运行中的 Pod
```

## 紧急绕过（Break-Glass）程序
```
1. 发现紧急情况 → 创建事件工单
2. 在 Pod 规格中添加 break-glass 注解
3. 记录覆盖操作并完成部署
4. 向安全团队告警 break-glass 使用情况
5. 事后处理：审查并对紧急镜像进行证明
6. 移除 break-glass 注解
```
