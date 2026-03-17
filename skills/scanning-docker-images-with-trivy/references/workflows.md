# 工作流程 - 使用 Trivy 扫描 Docker 镜像

## 工作流程 1：开发者本地扫描

```
[开发者构建镜像] --> [trivy image myapp:latest]
         |                            |
         v                            v
    修复 Dockerfile              审查发现结果
    更新依赖项                        |
         |                    +------+------+
         |                    |             |
         v                    v             v
    重新构建镜像       严重/高危          中/低危
         |               发现？           发现？
         |                 |               |
         v                 v               v
    重新扫描         立即修复           加入待办
                     后再提交           或 .trivyignore
```

## 工作流程 2：CI/CD 门禁扫描

```yaml
# 流水线阶段
构建 --> 扫描 --> 门禁决策 --> 部署/阻止

# 门禁策略
CRITICAL: 阻止部署，流水线失败（exit-code 1）
HIGH: 阻止部署到生产环境
MEDIUM: 告警，允许部署到预发环境
LOW: 仅供参考
```

## 工作流程 3：镜像仓库持续扫描

```
[镜像仓库中的镜像]
        |
        v
[Trivy 定期扫描（每日/每周）]
        |
        +--> [在现有镜像中检测到新 CVE]
        |            |
        |            v
        |     [创建 JIRA/GitHub 工单]
        |            |
        |            v
        |     [重新构建并推送已修补镜像]
        |
        +--> [无新 CVE]
                     |
                     v
              [记录干净扫描结果]
```

## 工作流程 4：完整 SBOM + 漏洞扫描流水线

```bash
#!/bin/bash
IMAGE="myapp:v1.0.0"

# 步骤 1：生成 SBOM
trivy image --format cyclonedx --output sbom.cdx.json "$IMAGE"

# 步骤 2：漏洞扫描
trivy image --format json --output vuln-report.json "$IMAGE"

# 步骤 3：许可证扫描
trivy image --scanners license --format json --output license-report.json "$IMAGE"

# 步骤 4：密钥扫描
trivy image --scanners secret --format json --output secret-report.json "$IMAGE"

# 步骤 5：配置扫描（如 Dockerfile 可用）
trivy config --format json --output config-report.json Dockerfile

# 步骤 6：生成 HTML 报告
trivy image --format template \
  --template "@contrib/html.tpl" \
  --output report.html "$IMAGE"

# 步骤 7：上传到依赖项追踪系统（如 Dependency-Track）
curl -X POST "https://dtrack.example.com/api/v1/bom" \
  -H "X-Api-Key: $DTRACK_API_KEY" \
  -F "project=$PROJECT_UUID" \
  -F "bom=@sbom.cdx.json"
```

## 工作流程 5：多镜像集群扫描

```bash
#!/bin/bash
# 扫描 Kubernetes 集群中的所有镜像

# 获取唯一镜像列表
IMAGES=$(kubectl get pods --all-namespaces -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' | sort -u)

echo "Scanning $(echo "$IMAGES" | wc -l) unique images..."

for IMAGE in $IMAGES; do
  echo "=== Scanning: $IMAGE ==="
  trivy image --severity CRITICAL,HIGH --exit-code 0 \
    --format json --output "scan_$(echo $IMAGE | tr '/:' '_').json" \
    "$IMAGE" 2>/dev/null
done

# 汇总结果
echo "Generating aggregate report..."
python3 aggregate_trivy_results.py scan_*.json > fleet_report.json
```

## 工作流程 6：Kubernetes 的 Trivy Operator

```yaml
# 通过 Helm 安装 Trivy Operator
# helm install trivy-operator aquasecurity/trivy-operator \
#   --namespace trivy-system --create-namespace

# 为每个工作负载自动创建 VulnerabilityReport
apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: pod-myapp-myapp
  namespace: default
spec:
  scanner:
    name: Trivy
    version: 0.50.0
report:
  summary:
    criticalCount: 2
    highCount: 5
    mediumCount: 12
    lowCount: 8
```
