# 工作流程 - OPA Gatekeeper 策略执行

## 阶段 1：安装 Gatekeeper

```bash
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm repo update
helm install gatekeeper gatekeeper/gatekeeper \
  --namespace gatekeeper-system --create-namespace \
  --set replicas=3 --set audit.replicas=1

kubectl -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager
```

## 阶段 2：部署 ConstraintTemplates

```bash
# 克隆 Gatekeeper 策略库
git clone https://github.com/open-policy-agent/gatekeeper-library.git

# 应用常用模板
kubectl apply -f gatekeeper-library/library/pod-security-policy/privileged-containers/template.yaml
kubectl apply -f gatekeeper-library/library/pod-security-policy/host-namespaces/template.yaml
kubectl apply -f gatekeeper-library/library/pod-security-policy/allow-privilege-escalation/template.yaml
kubectl apply -f gatekeeper-library/library/general/allowedrepos/template.yaml
kubectl apply -f gatekeeper-library/library/general/requiredlabels/template.yaml
kubectl apply -f gatekeeper-library/library/general/containerlimits/template.yaml
```

## 阶段 3：以 Dryrun 模式部署约束条件

```bash
kubectl apply -f - <<EOF
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sPSPPrivilegedContainer
metadata:
  name: block-privileged-dryrun
spec:
  enforcementAction: dryrun
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces:
      - kube-system
      - gatekeeper-system
EOF
```

## 阶段 4：审查审计违规情况

```bash
# 检查每个约束条件的违规情况
kubectl get constraints -o json | jq '.items[] | {
  name: .metadata.name,
  enforcement: .spec.enforcementAction,
  violations: (.status.violations // [] | length),
  total_violations: .status.totalViolations
}'

# 获取详细违规信息
kubectl get k8spsprivilegedcontainer block-privileged-dryrun -o json | jq '.status.violations[]'
```

## 阶段 5：切换至强制执行模式

```bash
# 审查违规情况并完成修复后，切换为 deny 模式
kubectl patch k8spsprivilegedcontainer block-privileged-dryrun \
  --type=merge -p '{"spec":{"enforcementAction":"deny"}}'
```

## 阶段 6：测试强制执行

```bash
# 此操作应被拒绝
kubectl run test-priv --image=nginx --overrides='{"spec":{"containers":[{"name":"test","image":"nginx","securityContext":{"privileged":true}}]}}'
# 预期结果：Error from server (Forbidden): admission webhook denied the request

kubectl delete pod test-priv --ignore-not-found
```

## 阶段 7：监控与维护

```bash
# 定期审计检查
kubectl get constraints -o wide

# 检查 Gatekeeper 健康状态
kubectl get pods -n gatekeeper-system
kubectl logs -n gatekeeper-system -l control-plane=controller-manager --tail=20
```
