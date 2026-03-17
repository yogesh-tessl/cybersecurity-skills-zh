# Helm Chart 安全审查检查清单

## Chart 元数据
- [ ] Chart.yaml 中 appVersion 和 version 准确无误
- [ ] 模板中无已废弃的 API 版本
- [ ] Chart 已使用 GPG 密钥签名

## 安全上下文默认值
- [ ] runAsNonRoot: true
- [ ] readOnlyRootFilesystem: true
- [ ] allowPrivilegeEscalation: false
- [ ] capabilities.drop: ALL
- [ ] seccompProfile: RuntimeDefault

## 资源管理
- [ ] 已设置 CPU 限制
- [ ] 已设置内存限制
- [ ] 已设置 CPU 请求
- [ ] 已设置内存请求

## 镜像安全
- [ ] 镜像使用摘要或固定标签（非 :latest）
- [ ] imagePullPolicy: Always
- [ ] 镜像仅来自受信任的仓库

## 密钥处理
- [ ] values.yaml 中无密钥信息
- [ ] 已配置外部密钥集成
- [ ] ServiceAccount Token 自动挂载已禁用

## 网络
- [ ] 已包含 NetworkPolicy 模板
- [ ] hostNetwork: false
- [ ] hostPID: false
- [ ] hostIPC: false

## RBAC
- [ ] 每次发布均创建独立 ServiceAccount
- [ ] RBAC 权限最小化
- [ ] 无 cluster-admin 绑定
