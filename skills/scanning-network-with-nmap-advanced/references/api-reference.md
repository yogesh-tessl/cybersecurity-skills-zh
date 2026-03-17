# API 参考：使用 Nmap 高级技术进行网络扫描

## python-nmap 库

### 安装
```bash
pip install python-nmap
```
需要系统已安装 Nmap 二进制文件（`nmap` 须在 PATH 中）。

### 核心类

#### `nmap.PortScanner()`
封装 Nmap 命令行工具的主扫描器类。

| 方法 | 参数 | 返回值 | 描述 |
|------|------|--------|------|
| `scan()` | `hosts`, `ports`, `arguments` | `dict` | 使用指定参数执行 Nmap 扫描 |
| `all_hosts()` | - | `list[str]` | 所有已扫描主机的 IP 列表 |
| `nmap_version()` | - | `tuple` | 已安装的 Nmap 版本 |
| `command_line()` | - | `str` | 实际执行的 Nmap 命令 |

#### 扫描结果访问
```python
scanner[host].state()              # 主机状态：'up' 或 'down'
scanner[host].all_protocols()      # ['tcp', 'udp']
scanner[host][proto].keys()        # 端口号列表
scanner[host][proto][port]         # 端口信息字典，含键：state, name, product, version
scanner[host].hostnames()          # [{'name': 'hostname', 'type': 'PTR'}]
scanner[host]['osmatch']           # 操作系统检测结果
```

### 常用 Nmap 参数
| 参数 | 用途 |
|------|------|
| `-sS` | TCP SYN 扫描（半开放，需要 root 权限） |
| `-sV` | 服务版本检测 |
| `-sC` | 运行默认 NSE 脚本 |
| `-O` | 操作系统识别 |
| `-sn` | 仅主机发现（不进行端口扫描） |
| `--script vuln` | 运行漏洞检测脚本 |
| `-T0` 至 `-T5` | 时序模板（偏执到疯狂） |
| `--min-rate N` | 最小每秒发包数 |
| `-PE -PP -PS` | ICMP 回显、时间戳、TCP SYN 发现探测 |
| `-oX file` | 以 XML 格式输出结果 |

### 输出解析
```python
scanner.csv()           # CSV 格式的扫描结果
scanner.scaninfo()      # 扫描元数据（类型、已扫描服务）
scanner.scanstats()     # 时序和主机统计信息
```

## 参考资料

- python-nmap 文档：https://pypi.org/project/python-nmap/
- Nmap 参考手册：https://nmap.org/book/man.html
- NSE 脚本分类：https://nmap.org/nsedoc/categories/
