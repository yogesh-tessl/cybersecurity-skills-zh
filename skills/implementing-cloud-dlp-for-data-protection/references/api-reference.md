# API 参考：实施云 DLP 进行数据保护

## 库

### google-cloud-dlp（Google Cloud DLP）
- **安装**: `pip install google-cloud-dlp`
- **文档**: https://cloud.google.com/dlp/docs/reference/libraries
- `DlpServiceClient()` -- 创建 DLP 客户端
- `inspect_content(parent, inspect_config, item)` -- 扫描内容中的敏感数据
- `deidentify_content(parent, deidentify_config, item)` -- 掩码/编辑敏感数据
- `create_inspect_template()` -- 可重用的检查配置
- `create_dlp_job()` -- 扫描 Cloud Storage、BigQuery、Datastore

### boto3 -- Amazon Macie
- **安装**: `pip install boto3`
- **文档**: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/macie2.html
- `enable_macie()` -- 启用 Macie 服务
- `create_classification_job()` -- 扫描 S3 存储桶中的敏感数据
- `list_findings()` / `get_findings()` -- 检索发现结果
- `create_custom_data_identifier()` -- 定义自定义 PII 模式

## GCP DLP 信息类型

| 类别 | 信息类型 |
|------|---------|
| PII | PERSON_NAME、EMAIL_ADDRESS、PHONE_NUMBER、DATE_OF_BIRTH |
| 金融 | CREDIT_CARD_NUMBER、IBAN_CODE、SWIFT_CODE |
| 美国特定 | US_SOCIAL_SECURITY_NUMBER、US_DRIVERS_LICENSE_NUMBER |
| 医疗 | US_HEALTHCARE_NPI、MEDICAL_RECORD_NUMBER |

## 去标识方法
- `CharacterMaskConfig` -- 用掩码字符替换字符
- `CryptoReplaceFfxFpeConfig` -- 保留格式加密
- `RedactConfig` -- 完全删除敏感内容
- `ReplaceWithInfoTypeConfig` -- 用信息类型名称替换

## Macie 发现结果类型
- `SensitiveData:S3Object/Personal` -- 发现 PII
- `SensitiveData:S3Object/Financial` -- 发现金融数据
- `SensitiveData:S3Object/Credentials` -- 检测到凭据
- `Policy:IAMUser/S3BucketPublic` -- 含敏感数据的公开存储桶

## 外部参考
- GCP DLP API: https://cloud.google.com/dlp/docs
- GCP 信息类型: https://cloud.google.com/sensitive-data-protection/docs/infotypes-reference
- Macie 用户指南: https://docs.aws.amazon.com/macie/latest/user/what-is-macie.html
- Azure Purview DLP: https://learn.microsoft.com/en-us/purview/dlp-learn-about-dlp
