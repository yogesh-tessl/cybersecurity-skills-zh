# 工作流程 - 使用 kube-bench 进行 Kubernetes CIS Benchmark

## 阶段 1：初始评估

```bash
# 将 kube-bench 部署为 Job
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl wait --for=condition=complete job/kube-bench --timeout=300s
kubectl logs job/kube-bench > baseline-report.txt
kubectl delete job kube-bench
```

## 阶段 2：分析结果

```bash
# 按状态统计结果数量
PASS=$(grep -c "\[PASS\]" baseline-report.txt)
FAIL=$(grep -c "\[FAIL\]" baseline-report.txt)
WARN=$(grep -c "\[WARN\]" baseline-report.txt)
echo "PASS: $PASS | FAIL: $FAIL | WARN: $WARN"

# 提取失败检查项及修复建议
grep -A 2 "\[FAIL\]" baseline-report.txt
```

## 阶段 3：修复失败项

### 优先级顺序：
1. 控制平面认证（第 1.2 节）
2. etcd 安全（第 2 节）
3. 工作节点 kubelet（第 4 节）
4. RBAC 与策略（第 5 节）

### 逐项修复后，重新运行对应章节检查：
```bash
kube-bench run --targets master --check 1.2.1
```

## 阶段 4：持续监控

```yaml
# kube-bench-cronjob.yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: kube-bench-scan
  namespace: security
spec:
  schedule: "0 6 * * 1"
  jobTemplate:
    spec:
      template:
        spec:
          hostPID: true
          containers:
          - name: kube-bench
            image: aquasec/kube-bench:v0.7.3
            command: ["kube-bench", "run", "--json"]
            volumeMounts:
            - name: var-lib-kubelet
              mountPath: /var/lib/kubelet
              readOnly: true
            - name: etc-kubernetes
              mountPath: /etc/kubernetes
              readOnly: true
          volumes:
          - name: var-lib-kubelet
            hostPath:
              path: /var/lib/kubelet
          - name: etc-kubernetes
            hostPath:
              path: /etc/kubernetes
          restartPolicy: Never
```

## 阶段 5：追踪改善效果

跨扫描对比 PASS/FAIL/WARN 数量，以衡量安全态势的持续改善效果。
