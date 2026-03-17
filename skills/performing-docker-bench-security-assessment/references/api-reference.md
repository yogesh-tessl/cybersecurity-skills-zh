# API 参考 — 执行 Docker Bench 安全评估

## 使用的库
- **subprocess**：运行 docker-bench-security 容器和 docker inspect 命令
- **json**：解析 docker inspect JSON 输出

## CLI 接口

```
python agent.py bench        # 运行完整的 docker-bench-security
python agent.py containers   # 检查运行中容器的配置
```

## 核心函数

### `run_docker_bench()`
使用宿主机访问权限运行 docker/docker-bench-security 容器，执行 CIS Benchmark 检查。

### `parse_bench_output(output)`
将 [WARN]、[PASS]、[NOTE] 行解析为按章节分类的结构化发现。

### `check_container_configs()`
检查所有运行中容器是否违反 CIS Docker Benchmark。

### 对容器执行的 CIS 检查

| 检查项 | CIS ID | 严重程度 |
|-------|--------|----------|
| 特权模式 | 5.4 | 严重 |
| 宿主机 PID 命名空间 | 5.15 | 高危 |
| 宿主机网络命名空间 | 5.13 | 高危 |
| 危险能力 | 5.3 | 高危 |
| 以 root 运行 | 4.1 | 中危 |
| 敏感宿主机挂载 | 5.5 | 高危 |

## 依赖
需要安装并可访问 Docker。除标准库外无需其他 Python 包。
