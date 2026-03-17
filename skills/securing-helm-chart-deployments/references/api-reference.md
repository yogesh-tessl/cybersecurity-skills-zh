# API 参考：保护 Helm Chart 部署

## Helm 安全命令

| 命令 | 描述 |
|------|------|
| `helm lint ./chart --strict` | 严格模式检查 Chart |
| `helm template release ./chart` | 本地渲染模板 |
| `helm verify chart.tgz` | 验证 Chart 签名 |
| `helm package ./chart --sign --key <key>` | 打包并签署 |
| `helm pull repo/chart --verify` | 拉取并验证 |

## 安全上下文字段

| 字段 | 推荐值 | 描述 |
|------|--------|------|
| `runAsNonRoot` | true | 防止以 root 运行 |
| `readOnlyRootFilesystem` | true | 不可变文件系统 |
| `allowPrivilegeEscalation` | false | 阻止权限提升 |
| `capabilities.drop` | [ALL] | 丢弃所有 Linux 能力 |
| `seccompProfile.type` | RuntimeDefault | 系统调用过滤 |

## 安全检查

| 检查项 | 严重级别 | 风险 |
|--------|----------|------|
| 特权容器 | 高 | 完整宿主机访问 |
| hostNetwork 已启用 | 高 | 网络命名空间逃逸 |
| hostPID 已启用 | 高 | 进程命名空间逃逸 |
| :latest 镜像标签 | 中 | 不可重现的构建 |
| 缺少资源限制 | 中 | 资源耗尽 DoS |
| 缺少 readOnlyRootFilesystem | 中 | 可写文件系统 |

## 模板扫描工具

| 工具 | 命令 |
|------|------|
| kubesec | `kubesec scan rendered.yaml` |
| checkov | `checkov -f rendered.yaml --framework kubernetes` |
| trivy | `trivy config rendered.yaml` |
| kube-linter | `kube-linter lint rendered.yaml` |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 helm/kubesec CLI |
| `re` | 标准库 | 渲染 YAML 中的模式匹配 |
| `yaml` | PyYAML >=6.0 | 解析 YAML 内容 |
| `json` | 标准库 | 报告生成 |

## 参考资料

- Helm 安全：https://helm.sh/docs/topics/provenance/
- Helm Secrets 插件：https://github.com/jkroepke/helm-secrets
- Kubesec：https://kubesec.io/
