# 工作流程 - Kubernetes 渗透测试（Penetration Testing）

## 工作流程 1：外部 Kubernetes 渗透测试

```
【范围定义】 --> 【侦察】 --> 【服务发现】
        |                     |                    |
        v                     v                    v
  确定目标            DNS、OSINT、          nmap 扫描 6443、8443
  交战规则（RoE）     云元数据              10250、2379、30000+
        |                     |                    |
        +---------------------+--------------------+
                              |
                              v
                    【自动化扫描】
                    kube-hunter --remote
                    kubescape scan
                    kube-bench（如有访问权限）
                              |
                    +---------+---------+
                    |                   |
                    v                   v
            【API Server 测试】   【Kubelet 测试】
            匿名认证              未认证访问
            RBAC 枚举             命令执行
            令牌窃取              Pod 列举
                    |                   |
                    +-------------------+
                              |
                              v
                    【漏洞利用】
                    部署特权 Pod
                    提取 Secret
                    横向移动到其他命名空间
                              |
                              v
                    【报告与修复】
```

## 工作流程 2：内部/已入侵前提测试

```
步骤 1：初始 Pod 访问
  - 在目标命名空间中部署测试 Pod
  - 收集服务账户令牌
  - 枚举权限：kubectl auth can-i --list

步骤 2：内部侦察
  - 列举命名空间、Pod、服务
  - 通过 DNS 发现内部服务
  - 检查元数据端点（云 IMDS）
  - 识别 NetworkPolicy 漏洞

步骤 3：权限提升（Privilege Escalation）
  - 检查通配符 RBAC 角色
  - 测试其他 Pod 的服务账户令牌
  - 尝试创建特权 Pod
  - 检查存在漏洞的准入控制器

步骤 4：横向移动（Lateral Movement）
  - 访问其他命名空间中的服务
  - 提取 Secret 和 ConfigMap
  - 尝试容器逃逸
  - 访问云提供商元数据

步骤 5：影响评估
  - 演示数据访问（Secret、PVC）
  - 展示集群级别的入侵路径
  - 记录攻击链
```

## 工作流程 3：渗透测试清理

```
【测试完成】
        |
        v
【删除所有渗透测试 Pod】
kubectl delete pods -l purpose=pentest -A
        |
        v
【删除测试 RBAC 资源】
kubectl delete rolebinding pentest-rb
kubectl delete serviceaccount pentest-sa
        |
        v
【验证清理完成】
kubectl get all -l purpose=pentest -A
        |
        v
【记录发现项并提交报告】
```
