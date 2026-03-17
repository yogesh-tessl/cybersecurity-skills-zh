# API 参考：实施 GCP Binary Authorization

## gcloud CLI 命令

```bash
# 启用 API
gcloud services enable binaryauthorization.googleapis.com containeranalysis.googleapis.com

# 在 GKE 集群上启用
gcloud container clusters update CLUSTER --enable-binauthz --zone ZONE

# 导出策略
gcloud container binauthz policy export --project PROJECT_ID

# 导入策略
gcloud container binauthz policy import policy.yaml

# 创建认证者
gcloud container binauthz attestors create ATTESTOR_NAME \
  --attestation-authority-note=NOTE_ID \
  --attestation-authority-note-project=PROJECT_ID

# 创建认证
gcloud container binauthz attestations sign-and-create \
  --artifact-url="gcr.io/PROJECT/IMAGE@DIGEST" \
  --attestor="ATTESTOR" --attestor-project="PROJECT" \
  --keyversion-project=PROJECT --keyversion-location=global \
  --keyversion-keyring=KEYRING --keyversion-key=KEY --keyversion=1
```

## 策略结构

| 字段 | 取值 | 描述 |
|------|------|------|
| `evaluationMode` | ALWAYS_ALLOW、ALWAYS_DENY、REQUIRE_ATTESTATION | 镜像的评估方式 |
| `enforcementMode` | ENFORCED_BLOCK_AND_AUDIT_LOG、DRYRUN_AUDIT_LOG_ONLY | 阻断或仅审计 |
| `globalPolicyEvaluationMode` | ENABLE、DISABLE | Google 维护的系统策略 |

## 紧急覆盖注解

```yaml
metadata:
  annotations:
    alpha.image-policy.k8s.io/break-glass: "Emergency - INC-12345"
```

## Cloud Logging 过滤器（持续验证违规）

```
resource.type="k8s_cluster"
logName="projects/PROJECT/logs/binaryauthorization.googleapis.com%2Fcontinuous_validation"
```

### 参考资料

- GCP Binary Authorization: https://cloud.google.com/binary-authorization/docs
- Container Analysis API: https://cloud.google.com/container-analysis/docs
- SLSA 框架: https://slsa.dev
