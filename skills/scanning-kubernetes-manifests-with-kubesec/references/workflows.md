# 工作流程 - Kubesec 清单扫描

## 扫描工作流程

### 提交前扫描（Pre-Commit Scanning）
1. 开发者在本地编写 Kubernetes 清单文件
2. pre-commit hook 对已修改的 YAML 文件运行 `kubesec scan`
3. 如果评分 < 0（严重问题），提交被阻止并附上整改指导
4. 开发者修复问题后重新提交

### CI/CD 流水线集成
1. 创建包含清单变更的 Pull Request
2. CI 任务对 PR 中的所有清单文件运行 kubesec 扫描
3. 将结果以评分明细作为 PR 评论发布
4. 门禁：任何清单评分低于阈值则阻止 PR 合并
5. 所有清单通过最低评分要求后才允许合并

### 准入控制（Admission Control）
1. 开发者通过 kubectl 或 GitOps 应用清单
2. ValidatingWebhook 拦截 API 请求
3. Kubesec webhook 实时扫描清单
4. 如发现严重问题，拒绝准入并附上说明
5. 通过检查的清单被允许进入集群

## 整改工作流程

### 评分提升流程
```
1. 对目标清单运行 kubesec scan
2. 查看 "advise" 部分获取加分项
3. 查看 "critical" 部分确认必须修复的问题
4. 按优先级顺序应用修复：
   a. 移除严重问题（privileged、hostPID、hostNetwork）
   b. 添加 seccomp profile（+4 分）
   c. 添加 AppArmor 注解（+3 分）
   d. 设置 readOnlyRootFilesystem（+1 分）
   e. 设置 runAsNonRoot（+1 分）
   f. 添加资源限制（各 +1 分）
5. 重新扫描以验证评分提升
6. 提交并推送加固后的清单
```

## 持续监控工作流程

### 定期集群扫描
1. CronJob 每日对所有已部署资源运行扫描
2. 从运行中集群提取清单：`kubectl get deploy -o yaml`
3. 对每个资源运行 kubesec 扫描
4. 将评分与上次扫描结果进行比对
5. 对评分下降或出现新严重问题发出告警
6. 生成每周安全态势报告

### 评分趋势
```
第 1 周：平均评分 2.3（基线）
第 2 周：平均评分 3.1（提升 +0.8）
第 3 周：平均评分 4.5（提升 +1.4）
第 4 周：平均评分 5.2（提升 +0.7 -- 目标：6.0）
```
