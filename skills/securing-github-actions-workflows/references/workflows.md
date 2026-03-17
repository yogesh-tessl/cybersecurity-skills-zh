# 工作流程参考：GitHub Actions 安全加固

## 加固检查清单

1. 将所有 Action 固定到 SHA 摘要
2. 设置严格的默认权限
3. 对所有用户可控输入进行净化处理
4. 切勿在 pull_request_target 中签出 PR 代码
5. 为生产环境启用环境保护
6. 为工作流文件配置 CODEOWNERS
7. 为 github-actions 启用 Dependabot
8. 每季度审查第三方 Action
9. 使用 OIDC 替代长期有效的云凭据
10. 添加 harden-runner 进行网络监控

## 权限范围参考

| 权限 | 适用场景 |
|------|---------|
| contents: read | 检出代码 |
| contents: write | 创建发布版本、推送标签 |
| security-events: write | 上传 SARIF 结果 |
| packages: write | 推送容器镜像 |
| deployments: write | 创建部署状态 |
| id-token: write | OIDC 云身份验证 |
| pull-requests: write | 在 PR 中评论 |

## 脚本注入（Script Injection）防护

```yaml
# 需要避免的危险模式：
run: echo "${{ github.event.issue.title }}"
run: echo "${{ github.event.comment.body }}"
run: echo "${{ github.head_ref }}"

# 安全替代方案：
env:
  TITLE: ${{ github.event.issue.title }}
run: echo "${TITLE}"
```
