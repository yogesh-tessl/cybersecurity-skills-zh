# 标准与参考资料

## 主要标准
- **CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0**: https://www.cisecurity.org/benchmark/ubuntu_linux
- **CIS Red Hat Enterprise Linux 9 Benchmark v2.0.0**: https://www.cisecurity.org/benchmark/red_hat_linux
- **NIST SP 800-123**：通用服务器安全指南
- **DISA STIG**：RHEL/Ubuntu 安全技术实施指南

## 合规映射
| 框架 | 要求 | Linux 加固覆盖 |
|-----------|------------|------------------------|
| PCI DSS 4.0 | 2.2 - 配置标准 | CIS Benchmark 应用 |
| NIST 800-53 | CM-6 配置设置 | 内核、服务和认证加固 |
| NIST 800-53 | AU-2 审计事件 | auditd 配置 |
| HIPAA | 164.312(a)(1) 访问控制 | SSH 加固、PAM 配置 |

## 辅助参考资料
- **Ansible Lockdown**: https://github.com/ansible-lockdown
- **OpenSCAP**: https://www.open-scap.org/
- **Lynis**: https://cisofy.com/lynis/
- **SCAP Security Guide**: https://github.com/ComplianceAsCode/content
