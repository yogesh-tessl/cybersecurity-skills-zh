# osquery 端点监控 — API 参考

## 安装

| 平台 | 命令 |
|------|------|
| macOS | `brew install osquery` |
| Ubuntu | `apt install osquery` |
| Windows | 从 osquery.io 下载 MSI 安装包 |

## 关键 osquery 数据表

| 数据表 | 描述 |
|--------|------|
| `processes` | 运行中的进程（pid、name、cmdline、uid） |
| `listening_ports` | 开放的网络端口及绑定进程 |
| `suid_bin` | 系统中的 SUID/SGID 二进制文件 |
| `crontab` | 计划的 cron 任务 |
| `authorized_keys` | 每个用户的 SSH 授权密钥 |
| `kernel_modules` | 已加载的内核模块 |
| `docker_containers` | Docker 容器状态 |
| `startup_items` | 启动/登录时的自启动项 |
| `file` | 文件元数据、哈希值、时间戳 |

## Fleet API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/api/v1/fleet/hosts` | 列出已注册主机 |
| GET | `/api/v1/fleet/hosts/{id}` | 主机详情 |
| POST | `/api/v1/fleet/queries` | 创建计划查询 |
| GET | `/api/v1/fleet/queries` | 列出查询 |

## osquery CLI

```bash
osqueryi --json "SELECT * FROM processes LIMIT 5"
osqueryctl start   # 启动 osquery 守护进程
osqueryctl config-check  # 验证配置
```

## 外部参考资料

- [osquery Schema](https://osquery.io/schema/)
- [Fleet 文档](https://fleetdm.com/docs)
- [osquery Packs](https://github.com/osquery/osquery/tree/master/packs)
