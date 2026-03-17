# 标准与框架参考

## MITRE ATT&CK — 权限提升（Privilege Escalation，TA0004）
| 技术 ID | 名称 | 描述 |
|-------------|------|-------------|
| T1548.001 | Setuid 和 Setgid | 利用 SUID/SGID 二进制文件 |
| T1548.003 | Sudo 与 Sudo 缓存（Sudo and Sudo Caching） | 滥用 sudo 配置错误 |
| T1068 | 利用漏洞进行权限提升（Exploitation for Privilege Escalation） | 内核/服务漏洞利用 |
| T1574.006 | 动态链接器劫持（Dynamic Linker Hijacking） | LD_PRELOAD/LD_LIBRARY_PATH 滥用 |
| T1053.003 | Cron | 滥用计划任务 |
| T1543.002 | Systemd 服务（Systemd Service） | 可写服务文件操控 |

## 常见内核 CVE
| CVE | 名称 | 内核版本范围 | CVSS |
|-----|------|-------------|------|
| CVE-2016-5195 | Dirty Cow | < 4.8.3 | 7.8 |
| CVE-2021-4034 | PwnKit (pkexec) | Polkit < 0.120 | 7.8 |
| CVE-2022-0847 | Dirty Pipe | 5.8 - 5.16.10 | 7.8 |
| CVE-2021-3156 | Baron Samedit (sudo) | sudo < 1.9.5p2 | 7.8 |
| CVE-2023-2640 | GameOver(lay) | Ubuntu 内核 | 7.8 |
| CVE-2023-0386 | OverlayFS | 5.11 - 6.2 | 7.8 |

## CIS Benchmark — Linux
- 确保 /etc/crontab 权限已配置（600 root:root）
- 确保定期审查 SUID/SGID 文件
- 确保 sudo 配置为使用伪终端（pseudo-TTY）
- 确保系统路径中不存在全局可写文件
