# OpenVAS 认证扫描 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| python-gvm | `pip install python-gvm` | GVM 协议客户端（GMP） |

## python-gvm 连接

```python
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeTransform

connection = UnixSocketConnection(path="/run/gvmd/gvmd.sock")
with Gmp(connection=connection, transform=EtreeTransform()) as gmp:
    gmp.authenticate("admin", "password")
```

## 核心 GMP 方法

| 方法 | 描述 |
|--------|-------------|
| `get_scan_configs()` | 列出扫描配置文件 |
| `get_credentials()` | 列出已存储的凭据 |
| `create_credential(name=, type=, login=, password=)` | 创建扫描凭据 |
| `create_target(name=, hosts=, ssh_credential_id=)` | 创建带凭据的扫描目标 |
| `create_task(name=, config_id=, target_id=, scanner_id=)` | 创建扫描任务 |
| `start_task(task_id)` | 启动扫描任务 |
| `get_task(task_id)` | 获取任务状态和进度 |
| `get_report(report_id, filter_string=)` | 获取扫描结果 |

## 扫描配置 ID

| 名称 | ID | 描述 |
|------|----|-------------|
| Full and fast | `daba56c8-73ec-11df-a475-002264764cea` | 默认综合扫描 |
| Full and deep | `708f25c4-7489-11df-8094-002264764cea` | 深度扫描，速度较慢 |
| Discovery | `8715c877-47a0-438d-98a3-27c7a6ab2196` | 仅网络发现 |

## 凭据类型

| 类型 | 协议 | 默认端口 |
|------|----------|-------------|
| USERNAME_PASSWORD (SSH) | SSH | 22 |
| USERNAME_PASSWORD (SMB) | SMB/WMI | 445 |
| USERNAME_PASSWORD (ESXi) | VMware | 443 |
| SNMP | SNMP | 161 |

## OpenVAS CLI（ospd-openvas）

```bash
gvm-cli socket --socketpath /run/gvmd/gvmd.sock --xml "<get_version/>"
greenbone-feed-sync --type SCAP     # 同步漏洞数据
greenbone-feed-sync --type CERT     # 同步 CERT 安全公告
greenbone-feed-sync --type GVMD_DATA  # 同步扫描配置
```

## 外部参考资料

- [python-gvm 文档](https://python-gvm.readthedocs.io/)
- [Greenbone 社区版](https://greenbone.github.io/docs/latest/)
- [GMP 协议参考](https://docs.greenbone.net/API/GMP/gmp-22.04.html)
