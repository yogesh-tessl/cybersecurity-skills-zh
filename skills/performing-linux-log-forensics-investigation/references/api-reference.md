# API 参考 — 执行 Linux 日志取证调查

## 使用的库
- **re**：日志条目的模式匹配（IP、用户、时间戳、可疑命令）
- **gzip**：读取压缩日志文件（.gz）
- **pathlib**：文件系统操作
- **collections.Counter**：汇总暴力破解 IP、命令标签

## CLI 接口
```
python agent.py auth --file /var/log/auth.log
python agent.py syslog --file /var/log/syslog
python agent.py history --file /home/user/.bash_history
python agent.py timeline --files /var/log/auth.log /var/log/syslog /var/log/kern.log
```

## 核心函数

### `analyze_auth_log(log_file)` — 认证日志分析
检测：登录失败、登录成功、sudo 命令、SSH 事件。
识别暴力破解嫌疑（同一 IP 失败次数 >=5）。

### `analyze_syslog(log_file)` — 系统日志异常检测
标记：错误/关键消息、内核异常（segfault、OOM、panic）、cron 任务。

### `analyze_command_history(history_file)` — 可疑命令检测
12 种模式：远程代码执行（curl|sh）、反向 shell、base64 解码、
crontab 修改、防火墙清空、历史记录清除、破坏性命令。

### `timeline_analysis(log_files)` — 多源时间线重建
合并多个日志文件的事件并按时间戳排序。
支持 syslog 格式（Mon DD HH:MM:SS）和 ISO 8601。

## 可疑命令标签
| 标签 | 模式 |
|------|------|
| REMOTE_CODE_EXECUTION | curl/wget 管道到 sh/bash |
| BASH_REVERSE_SHELL | /dev/tcp/ 用法 |
| NETCAT_LISTENER | nc -e/-l/-p |
| HISTORY_CLEAR | history -c |
| DESTRUCTIVE_COMMAND | rm -rf / |

## 依赖项
无外部包 — 仅使用 Python 标准库。
