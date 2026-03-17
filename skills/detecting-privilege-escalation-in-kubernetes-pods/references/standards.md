# 标准 - 检测 Kubernetes Pod 中的权限提升

## MITRE ATT&CK for Containers

| 技术编号 | 名称 | 描述 |
|-----------|-----|-------------|
| Escape to Host | T1611 | 通过权限提升逃逸容器 |
| Exploitation for Privilege Escalation | T1068 | 从容器内利用内核漏洞 |
| Abuse Elevation Control | T1548 | Setuid/setgid 二进制利用 |
| Valid Accounts | T1078 | 服务账户令牌窃取 |
| Create Account | T1136 | 在容器内修改 /etc/passwd |

## CIS Kubernetes Benchmark v1.8
- 5.2.1-5.2.9：Pod 安全标准
- 5.7.3：为 Pod 应用安全上下文

## NIST SP 800-190
- 第 4.3 节：容器运行时漏洞
- 第 5.4 节：针对权限提升的运行时监控

## Pod 安全标准

| 配置文件 | 级别 | 关键限制 |
|---------|-------|-----------------|
| Privileged | 不受限制 | 无任何限制 |
| Baseline | 最低限制 | 禁止特权模式、hostPID/hostNetwork |
| Restricted | 严格限制 | 非 root 运行、丢弃所有 capabilities、禁止权限提升 |
