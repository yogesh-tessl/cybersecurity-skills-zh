# 标准与参考资料 - Kubernetes RBAC

## Kubernetes 文档
- **RBAC 授权**：https://kubernetes.io/docs/reference/access-authn-authz/rbac/
- **认证**：https://kubernetes.io/docs/reference/access-authn-authz/authentication/
- **审计日志**：https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/

## 安全基准
- **CIS Kubernetes Benchmark**：第 5.1 节 - RBAC 与服务账户
- **NSA/CISA Kubernetes 加固指南**：https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF

## NIST 标准
- **NIST SP 800-53 Rev 5**：AC-2、AC-3、AC-5、AC-6、AU-3、AU-12
- **NIST SP 800-190**：应用程序容器安全指南

## 工具
- **kubectl auth can-i**：测试 RBAC 权限
- **rakkess**：查看 Kubernetes 资源的访问矩阵
- **rbac-lookup**：查找用户/组的角色和绑定关系
- **KubiScan**：扫描有风险的 RBAC 配置
- **kube-bench**：Kubernetes CIS 基准检查工具
