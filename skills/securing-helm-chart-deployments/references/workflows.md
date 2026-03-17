# 工作流程 - Helm Chart 部署安全加固

## 阶段 1：Chart 开发安全
1. 在 values.yaml 中设置安全默认值（非 root 运行、只读文件系统、资源限制）
2. 添加网络策略（Network Policy）模板
3. 使用外部密钥引用（External Secrets）
4. 使用 `helm lint --strict` 进行代码检查

## 阶段 2：CI 流水线
1. 渲染模板：`helm template test ./chart -f values.yaml > rendered.yaml`
2. 代码检查：`helm lint ./chart --strict`
3. 扫描：`kube-linter lint rendered.yaml`
4. 扫描：`checkov -f rendered.yaml --framework kubernetes`
5. 对 chart 签名：`helm package ./chart --sign`

## 阶段 3：部署
1. 验证 chart 签名：`helm verify chart.tgz`
2. 使用生产环境配置部署：`helm install release ./chart -f values-prod.yaml`
3. 验证部署：`helm test release`

## 阶段 4：部署后验证
1. 验证安全上下文：`kubectl get pods -o jsonpath='{.items[*].spec.securityContext}'`
2. 检查网络策略已应用
3. 验证密钥来自外部存储

## 阶段 5：维护
1. 更新锁定文件中的 chart 版本
2. 依赖项更新后重新扫描
3. 每年轮换签名密钥
