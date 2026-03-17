# 网络欺骗蜜罐参考

## OpenCanary 安装

```bash
# Ubuntu/Debian
sudo apt-get install python3-dev python3-pip python3-virtualenv libssl-dev libpcap-dev
virtualenv canary-env && source canary-env/bin/activate
pip install opencanary

# Docker
docker pull thinkst/opencanary
docker run -d --network host -v /path/to/config:/etc/opencanaryd thinkst/opencanary
```

## OpenCanary CLI

```bash
# 生成默认配置
opencanaryd --copyconfig

# 启动守护进程
opencanaryd --start

# 停止守护进程
opencanaryd --stop

# 检查状态
opencanaryd --status

# 在前台运行（调试模式）
opencanaryd --dev
```

## 配置文件（`/etc/opencanaryd/opencanary.conf`）

```json
{
    "device.node_id": "honeypot-dmz-01",
    "ssh.enabled": true,
    "ssh.port": 22,
    "ssh.version": "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.3",
    "http.enabled": true,
    "http.port": 80,
    "http.banner": "Apache/2.4.41 (Ubuntu)",
    "http.skin": "nasLogin",
    "smb.enabled": true,
    "smb.filelist": [{"name": "passwords.xlsx", "type": "xlsx"}],
    "ftp.enabled": true,
    "ftp.port": 21,
    "ftp.banner": "FTP server ready",
    "mysql.enabled": true,
    "mysql.port": 3306,
    "rdp.enabled": true,
    "rdp.port": 3389
}
```

## 可用服务模块

| 服务 | 配置键 | 默认端口 | 交互级别 |
|------|--------|---------|---------|
| SSH | ssh.enabled | 22 | 中 |
| HTTP | http.enabled | 80 | 低-中 |
| FTP | ftp.enabled | 21 | 低 |
| SMB | smb.enabled | 445 | 低 |
| MySQL | mysql.enabled | 3306 | 低 |
| RDP | rdp.enabled | 3389 | 低 |
| Telnet | telnet.enabled | 23 | 低 |
| SNMP | snmp.enabled | 161 | 低 |
| Git | git.enabled | 9418 | 低 |
| Redis | redis.enabled | 6379 | 低 |
| VNC | vnc.enabled | 5000 | 低 |

## 日志格式（JSON，每行一条）

```json
{
    "dst_host": "10.0.0.50",
    "dst_port": 22,
    "src_host": "10.0.0.100",
    "src_port": 45321,
    "logtype": 3001,
    "node_id": "honeypot-dmz-01",
    "utc_time": "2025-03-01 14:30:00.123456",
    "logdata": {"USERNAME": "admin", "PASSWORD": "password123"}
}
```

## 日志类型代码

| 代码 | 服务 | 事件 |
|------|------|------|
| 1001 | FTP | 登录尝试 |
| 2001 | HTTP | 登录尝试 |
| 3001 | SSH | 登录尝试 |
| 5001 | SMB | 文件打开 |
| 6001 | Telnet | 登录尝试 |
| 7001 | MySQL | 登录尝试 |
| 8001 | RDP | 登录尝试 |

## Cowrie SSH 蜜罐

```bash
# Docker 部署
docker run -d -p 22:2222 cowrie/cowrie

# 会话回放
bin/playlog log/tty/20250301-143000-abc123.log
```

## Syslog 转发

```json
{
    "logger": {
        "class": "PyLogger",
        "kwargs": {
            "handlers": {
                "syslog": {
                    "class": "logging.handlers.SysLogHandler",
                    "address": ["siem.example.com", 514]
                }
            }
        }
    }
}
```
