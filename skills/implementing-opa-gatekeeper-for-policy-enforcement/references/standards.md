# 标准与参考 - OPA Gatekeeper 策略强制执行

## 行业标准

### NIST SP 800-190
- 第 4.1 节：镜像漏洞 - 强制执行镜像注册表限制
- 第 4.2 节：镜像配置缺陷 - 强制执行安全上下文要求
- 第 5.2 节：注册表安全 - 限制允许的镜像来源

### CIS Kubernetes Benchmark v1.8
- 5.2.1：确保 Pod 不能运行特权容器
- 5.2.2：确保 Pod 不能共享主机 PID 命名空间
- 5.2.3：确保 Pod 不能共享主机 IPC 命名空间
- 5.2.4：确保 Pod 不能共享主机网络命名空间
- 5.2.5：确保容器不允许权限提升
- 5.2.6：确保容器不以 root 运行
- 5.2.7：确保 Pod 使用 seccomp 配置文件
- 5.2.8：确保 Pod 限制卷类型
- 5.2.9：确保 Pod 限制主机路径卷
- 5.7.1：使用命名空间创建管理边界
- 5.7.2：确保设置 seccomp 配置文件
- 5.7.3：将安全上下文应用于 Pod

### NSA/CISA Kubernetes 加固指南
- 第 2 节：Pod 安全 - 准入控制强制执行
- 建议使用准入控制器强制执行安全基线

## Gatekeeper 策略库

| 模板 | 用途 | CIS 映射 |
|----------|---------|-------------|
| K8sPSPPrivilegedContainer | 阻止特权容器 | 5.2.1 |
| K8sPSPHostNamespace | 阻止主机 PID/IPC/网络 | 5.2.2-5.2.4 |
| K8sPSPAllowPrivilegeEscalation | 阻止权限提升 | 5.2.5 |
| K8sPSPRunAsNonRoot | 要求非 root | 5.2.6 |
| K8sPSPSeccomp | 要求 seccomp 配置文件 | 5.2.7 |
| K8sPSPVolumeTypes | 限制卷类型 | 5.2.8 |
| K8sPSPHostFilesystem | 限制 hostPath | 5.2.9 |
| K8sAllowedRepos | 限制镜像注册表 | 5.1.1 |
| K8sRequiredLabels | 强制执行标签标准 | 组织性 |
| K8sContainerLimits | 强制执行资源限制 | 运营性 |

## 合规映射

### PCI DSS v4.0
- 要求 2.2：按配置标准确保系统组件安全
- 要求 6.3.2：使用自动化控制安全开发软件

### SOC 2
- CC6.1：对系统组件的逻辑访问受到限制
- CC8.1：基础设施变更受到控制
