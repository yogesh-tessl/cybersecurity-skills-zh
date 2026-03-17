# 标准参考 — Kubernetes 渗透测试（Kubernetes Penetration Testing）

## MITRE ATT&CK 容器技术

### 相关技术
| ID | 技术 | 阶段 |
|----|-----------|-------|
| T1609 | 容器管理命令（Container Administration Command） | 执行（Execution） |
| T1610 | 部署容器（Deploy Container） | 执行（Execution） |
| T1611 | 逃逸至宿主机（Escape to Host） | 权限提升（Privilege Escalation） |
| T1613 | 容器与资源发现（Container and Resource Discovery） | 发现（Discovery） |
| T1612 | 在宿主机构建镜像（Build Image on Host） | 防御规避（Defense Evasion） |
| T1552.007 | 容器 API（Container API） | 凭据访问（Credential Access） |

## CIS Kubernetes Benchmark v1.8

### 主节点检查
- 1.1：控制平面配置文件（Control Plane Configuration Files）
- 1.2：API Server（匿名认证、RBAC、审计日志）
- 1.3：控制器管理器（Controller Manager）
- 1.4：调度器（Scheduler）

### 工作节点检查
- 4.1：工作节点配置文件（Worker Node Configuration Files）
- 4.2：Kubelet（匿名认证、授权模式）

### 策略
- 5.1：RBAC 与服务账户
- 5.2：Pod 安全标准（Pod Security Standards）
- 5.3：网络策略（Network Policies）
- 5.4：密钥管理（Secrets Management）

## NSA/CISA Kubernetes 加固指南

### 关键领域
- 扫描容器和 Pod 的漏洞
- 以非 root 用户运行容器
- 使用网络策略限制流量
- 对静态密钥进行加密
- 对所有 API 调用进行审计日志记录
- 定期扫描配置错误

## OWASP Kubernetes Top 10

1. K01：不安全的工作负载配置（Insecure Workload Configurations）
2. K02：供应链漏洞（Supply Chain Vulnerabilities）
3. K03：权限过宽的 RBAC（Overly Permissive RBAC）
4. K04：缺乏集中式策略执行（Lack of Centralized Policy Enforcement）
5. K05：日志记录与监控不足（Inadequate Logging and Monitoring）
6. K06：认证缺陷（Broken Authentication）
7. K07：缺失网络分段（Missing Network Segmentation）
8. K08：密钥管理失败（Secrets Management Failures）
9. K09：集群组件配置错误（Misconfigured Cluster Components）
10. K10：过时且存在漏洞的 Kubernetes 组件（Outdated and Vulnerable Kubernetes Components）
