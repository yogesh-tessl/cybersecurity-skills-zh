# OpenVAS 认证扫描 - 配置模板

## 扫描服务账户要求

### Linux SSH 扫描账户
```bash
# 在目标主机上创建专用扫描用户
sudo useradd -r -s /bin/bash -m -c "OpenVAS Scan Account" openvas_scan
sudo usermod -aG sudo openvas_scan  # 或授予特定的 sudoers 条目

# 认证扫描的最小 sudoers 配置
# /etc/sudoers.d/openvas_scan
openvas_scan ALL=(ALL) NOPASSWD: /usr/bin/dpkg -l
openvas_scan ALL=(ALL) NOPASSWD: /usr/bin/rpm -qa
openvas_scan ALL=(ALL) NOPASSWD: /bin/cat /etc/shadow
openvas_scan ALL=(ALL) NOPASSWD: /usr/sbin/dmidecode
openvas_scan ALL=(ALL) NOPASSWD: /sbin/ip addr
```

### Windows SMB 扫描账户
```
Domain: CORP
Account: svc_openvas_scan
Groups: Domain Users, Local Administrators (on targets)
Password Policy: 32+ character randomly generated
Account Type: Service account (no interactive login)
Logon Hours: Restricted to scan window (e.g., Sunday 2-6 AM)
```

## 目标组定义

| 目标组 | 主机 | 凭据类型 | 扫描计划 |
|-------------|-------|----------------|---------------|
| Linux 生产环境 | 10.1.0.0/24 | SSH Key | 每周日凌晨 2 点 |
| Linux 开发环境 | 10.2.0.0/24 | SSH Key | 每月第一个周日 |
| Windows 服务器 | 10.1.1.0/24 | SMB Domain | 每周日凌晨 3 点 |
| Windows 工作站 | 10.3.0.0/16 | SMB Domain | 每月第一个周日 |
| ESXi 主机 | 10.1.2.10-20 | ESXi Root | 每月第一个周日 |

## 扫描配置选择指南

| 场景 | 推荐配置 | 最大并发 NVT 数 | 备注 |
|----------|-------------------|--------------------|----|
| 生产环境（低影响） | Full and fast | 4 | 仅使用安全检测项 |
| 预发布/QA | Full and deep | 10 | 可能触发 IDS 告警 |
| PCI 合规 | Full and fast + PCI NVTs | 4 | 将发现映射到 PCI 要求 |
| 补丁后验证 | System Discovery + 定向扫描 | 20 | 快速验证扫描 |

## 扫描前检查清单

- [ ] 漏洞库同步已在过去 24 小时内完成
- [ ] 扫描凭据已在样本主机上测试并验证
- [ ] 扫描窗口的变更管理工单已审批
- [ ] 扫描器 IP 的 IDS/IPS 例外已配置
- [ ] 已通知系统负责人扫描窗口时间
- [ ] 历史扫描结果已归档
- [ ] 报告存储空间充足（>10GB）
- [ ] 扫描器系统健康状态已验证（CPU、内存、磁盘）
