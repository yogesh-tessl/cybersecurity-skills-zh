# API 参考：Osquery 终端监控

## osquery.conf 结构
```json
{
  "options": {
    "logger_plugin": "filesystem",
    "logger_path": "/var/log/osquery",
    "database_path": "/var/osquery/osquery.db",
    "worker_threads": "2"
  },
  "schedule": {
    "query_name": {
      "query": "SELECT * FROM processes;",
      "interval": 300,
      "description": "描述"
    }
  },
  "file_paths": {
    "category": ["/etc/%%", "/usr/bin/%%"]
  }
}
```

## 关键 Osquery 数据表
| 数据表 | 描述 |
|--------|------|
| processes | 运行中的进程（pid、name、path、cmdline、uid） |
| listening_ports | 开放的监听端口（pid、port、protocol） |
| process_open_sockets | 活动的网络连接 |
| crontab | Cron 作业条目 |
| suid_bin | SUID/SGID 二进制文件 |
| file | 文件元数据（path、size、mtime、sha256） |
| kernel_modules | 已加载的内核模块 |
| authorized_keys | SSH 授权密钥 |
| startup_items | 启动/登录项 |
| shell_history | Shell 命令历史 |

## 结果日志格式（JSON Lines）
```json
{"name":"query_name","action":"added","columns":{"pid":"1234","name":"suspicious"},"unixTime":"1705312200"}
```
- `action`："added"（新行）或 "removed"（行消失）
- `columns`：查询结果列的键值对

## osquery CLI
```bash
osqueryi "SELECT * FROM processes WHERE name = 'nc';"
osqueryctl start   # 启动守护进程
osqueryctl config-check  # 验证配置
```
