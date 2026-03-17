# 工作流程 - 使用 Falco 规则检测容器逃逸

## 阶段 1：部署 Falco

### 在 Kubernetes 上安装
```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update

helm install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set driver.kind=ebpf \
  --set falcosidekick.enabled=true \
  --set falcosidekick.webui.enabled=true \
  --set collectors.containerd.enabled=true

kubectl -n falco rollout status daemonset/falco --timeout=120s
```

### 验证部署
```bash
kubectl get pods -n falco -o wide
kubectl logs -n falco -l app.kubernetes.io/name=falco --tail=10
```

## 阶段 2：部署自定义逃逸检测规则

### 创建包含自定义规则的 ConfigMap
```bash
kubectl create configmap falco-escape-rules -n falco \
  --from-file=container-escape.yaml=/path/to/container-escape.yaml

# 重启 Falco 以加载新规则
kubectl rollout restart daemonset/falco -n falco
```

### 验证规则已加载
```bash
kubectl exec -n falco $(kubectl get pod -n falco -l app.kubernetes.io/name=falco -o jsonpath='{.items[0].metadata.name}') -- \
  falco --list | grep -i escape
```

## 阶段 3：测试检测效果

### 测试 1 - 特权容器
```bash
kubectl run escape-test-priv --image=alpine --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"test","image":"alpine","command":["sleep","30"],"securityContext":{"privileged":true}}]}}'

# 检查告警
kubectl logs -n falco -l app.kubernetes.io/name=falco --tail=5 | grep -i privileged
kubectl delete pod escape-test-priv
```

### 测试 2 - 敏感文件访问
```bash
kubectl run escape-test-shadow --image=alpine --restart=Never -- cat /etc/shadow
kubectl logs -n falco -l app.kubernetes.io/name=falco --tail=5 | grep -i shadow
kubectl delete pod escape-test-shadow
```

### 测试 3 - Shell 进程启动
```bash
kubectl exec -it deploy/some-app -- /bin/sh
# 在 Falco 日志中应看到 "Terminal shell in container"（容器内出现终端 Shell）
```

## 阶段 4：集成告警

### 配置 Falcosidekick 输出
```yaml
# values-sidekick.yaml
config:
  slack:
    webhookurl: "https://hooks.slack.com/services/XXX/YYY/ZZZ"
    minimumpriority: "warning"
  elasticsearch:
    hostport: "https://elasticsearch:9200"
    index: "falco"
    minimumpriority: "notice"
  prometheus:
    enabled: true
```

```bash
helm upgrade falco falcosecurity/falco -n falco \
  -f values-sidekick.yaml
```

## 阶段 5：调优与维护

### 处理误报（False Positive）
```yaml
# 向规则添加例外
- rule: Terminal shell in container
  append: true
  exceptions:
    - name: known_shell_spawners
      fields: [container.image.repository]
      comps: [in]
      values:
        - [my-debug-image, kubectl-debug]
```

### 日常维护
1. 每周更新 Falco 规则：`falcoctl artifact install falco-rules`
2. 每次 Falco 发版后审查新的 maturity_stable 规则
3. 将 Falco 告警与 Kubernetes 审计日志进行关联分析
4. 每月开展逃逸模拟演练
