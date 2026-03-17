# API 参考 — 执行 Kubernetes etcd 安全评估

## 使用的库
- **subprocess**：执行 kubectl、etcdctl 命令
- **json**：解析 Kubernetes API 资源输出
- **re**：从 API server 参数中提取 etcd 服务器 URL

## CLI 接口
```
python agent.py [--kubeconfig ~/.kube/config] encrypt
python agent.py access --endpoint https://127.0.0.1:2379 [--cert client.crt --key client.key --cacert ca.crt]
python agent.py secrets
python agent.py tls
python agent.py full [--endpoint https://127.0.0.1:2379]
```

## 核心函数

### `check_etcd_encryption(kubeconfig)` — 验证静态加密
检查 kube-apiserver Pod 参数中是否有 `--encryption-provider-config`、审计日志和 TLS。

### `check_etcd_access(endpoint, cert, key, cacert)` — 测试访问控制
使用 etcdctl 检查健康状态并测试未认证读取访问。
若数据在无凭据情况下可读，则为严重（CRITICAL）发现。

### `dump_secrets_check(kubeconfig)` — 审计存储的密钥
列出所有集群密钥，按类型分类，识别敏感命名模式。

### `check_etcd_tls_config()` — 验证 TLS 证书
检查 etcd Pod 参数中的对等节点 TLS、客户端 TLS 和客户端证书认证。

### `full_assessment(kubeconfig, endpoint)` — 全面安全扫描
将所有检查合并为单一报告并进行风险等级分类。

## 安全检查
| 检查项 | 参数 | 风险 |
|-------|------|------|
| 静态加密 | --encryption-provider-config | 缺失则为严重 |
| 客户端 TLS | --cert-file / --key-file | 缺失则为高危 |
| 对等节点 TLS | --peer-cert-file / --peer-key-file | 缺失则为高危 |
| 客户端证书认证 | --client-cert-auth=true | 缺失则为中危 |
| 未认证访问 | 无证书执行 etcdctl get | 严重 |

## 依赖
系统：kubectl、etcdctl（etcd 客户端）
无需 Python 包。
