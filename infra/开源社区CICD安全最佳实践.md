# 开源社区基础设施 CI/CD 系统安全最佳实践

## 1 范围与目标

### 1.1 适用范围

本实践指南面向开源社区基础设施的全部参与方，涵盖：

- **基础设施提供方**：运营 CI/CD 平台、代码托管服务、制品仓库、包管理仓库的组织或团队（如 GitHub、GitLab、GitCode、AtomGit、Jenkins 共享实例的运维方，以及自建 CI/CD 集群的组织）
- **使用方**：在上述基础设施上创建项目、配置流水线、管理制品的组织或团队（如开源项目维护者、企业研发团队），以及向代码仓库提交代码的项目维护者（Maintainer / Committer）

### 1.2 安全目标

本实践指南旨在帮助各方系统性消减以下高风险威胁：

- **账密泄露**：包括基础设施环境口令（云平台密钥、数据库密码、K8s secret）、Git 仓库访问口令、项目维护者（Maintainer / Committer）工作电脑本地密钥、所在公司内部系统口令等，因硬编码、日志泄露、内存扫描等原因暴露
- **通过门禁环境横向移动污染制品仓**：攻击者利用薄弱的门禁控制或缺失的构建环境隔离，从一个项目的构建环境横向渗透至其他项目或制品仓库，注入恶意代码或替换制品
- **供应链投毒**：通过篡改构建步骤、劫持依赖来源、伪造制品出处等方式实施投毒攻击

### 1.3 参考标准

本实践指南基于以下行业标准和最佳实践编写：

| 标准/框架 | 发布方 | 参考价值 |
|---|---|---|
| SLSA v0.1/v1.2 | OpenSSF (Linux Foundation) | 构建环境隔离、制品完整性、出处证明的分级要求 |
| NIST SSDF v1.1 (SP 800-218) | 美国国家标准与技术研究院 | 安全开发全生命周期实践、DevSecOps 集成 |
| OpenSSF Scorecard v5.5 | OpenSSF | 仓库安全实践自动化评估标准 |
| Microsoft DevOps Security Benchmark | Microsoft | CI/CD 全生命周期安全控制基线 |
| PCI-DSS / SOC 2 / ISO 27001 | 各标准组织 | 合规框架对 CI/CD 基础设施的监控与审计要求 |

---

## 2 关键威胁模型

### 2.1 威胁分类

本实践指南识别以下六类关键威胁，按攻击路径组织：

#### TH-1: 项目维护者密钥误提交至代码仓库

**描述**：项目维护者（Maintainer / Committer）在提交代码时，将个人密钥、公司系统口令、云平台 API Key 等硬编码到源码、配置文件或构建脚本中，密钥随代码推送至 Git 仓库。

**攻击路径**：
- 攻击者通过公开仓库搜索或代码扫描工具获取明文密钥
- 利用泄露的密钥直接访问对应服务（云平台、数据库、内部系统等）
- 即使密钥从代码中删除，Git 历史记录仍保留，可被追溯

**历史案例**：Snyk 2025 年报告显示 GitHub 上泄露凭证达 2800 万个；GitHub 2023 年统计公开仓库中发现 130 万个 secret。

#### TH-2: CI/CD 工作流日志或内存泄露密钥

**描述**：恶意代码或被投毒的第三方 Action 在 CI 构建过程中，将环境变量中的密钥输出到工作流日志，或扫描 runner 内存获取 GITHUB_TOKEN 等敏感信息。

**攻击路径**：
- 攻击者投毒第三方 GitHub Action 或 npm 包
- 项目维护者（Maintainer / Committer）仓库引用被投毒的 Action/依赖
- 构建执行时，恶意代码将 `$GITHUB_TOKEN`、`$AWS_SECRET_ACCESS_KEY` 等打印至日志
- 攻击者从公开的工作流日志中获取密钥

**历史案例**：2025 年 tj-actions 和 reviewdog 供应链攻击事件，攻击者通过将密钥打印到 CI 日志实施窃取，并利用窃取的凭证连锁攻击 tj-actions/changed-files。

#### TH-3: 通过薄弱门禁实现横向移动

**描述**：攻击者通过一个项目获取 CI/CD 环境的访问权限后，利用过度宽松的门禁控制横向移动至其他项目、共享 runner 或制品仓库。

**攻击路径**：
- 攻击者通过 PR 注入恶意代码到一个低权限项目
- 该项目的 CI runner 具有过度的跨项目权限或网络访问范围
- 利用 `CI_JOB_TOKEN`（GitLab/GitCode）或 `GITHUB_TOKEN`（GitHub）的默认过度授权，访问其他项目的代码、制品或密钥
- 最终污染共享制品仓库中的制品

**历史案例**：2024 年 Sisense 事件，攻击者通过共享 runner 的横向移动窃取客户密钥；SolarWinds 事件中攻击者利用构建环境横向渗透注入 SUNBURST 后门。

#### TH-4: 构建环境未隔离导致投毒

**描述**：构建环境未实现作业间隔离（如持久化 runner、共享缓存、无网络隔离），导致一次构建可能被前一次构建污染，或攻击者可从构建环境中获取平台签名密钥。

**攻击路径**：
- 持久化 runner 在作业间保留状态，攻击者可通过一个项目部署持久化工具（如 reverse shell）
- 后续其他项目的构建在同一 runner 上执行时，被恶意工具感染
- 缓存投毒：攻击者污染共享构建缓存，使其他项目构建时拉取到被篡改的依赖

#### TH-5: 制品篡改与出处伪造

**描述**：构建完成后的制品在存储或传输过程中被篡改，或攻击者伪造构建出处证明（provenance），使消费者无法区分合法制品与恶意制品。

**攻击路径**：
- 制品仓库缺乏访问控制和签名验证
- 攻击者替换制品仓库中的包版本（标签重定向）
- 消费者拉取到被替换的制品，以为是合法版本

**历史案例**：reviewdog/tj-actions 事件中，攻击者将所有版本标签重定向至同一个恶意 commit。

#### TH-6: 特权容器与 Docker-in-Docker 逃逸

**描述**：构建环境使用特权模式容器或 Docker-in-Docker（DinD），攻击者利用容器逃逸漏洞获取宿主机权限。

**攻击路径**：
- CI 构建使用 privileged Docker 执行器
- 恶意构建代码利用容器逃逸获取 runner 宿主机 root 权限
- 从宿主机进一步渗透至集群其他节点或制品存储

---

## 3 安全防护目标

基于上述威胁模型，本实践指南建议按以下优先级推进防护目标落地：

| 编号 | 防护目标 | 对应威胁 | 优先级 |
|---------|---------|---------|-------|
| SR-01 | 所有密钥不得以明文形式出现在代码仓库中 | TH-1 | P0 |
| SR-02 | CI/CD 工作流中的密钥不得被输出到日志或传递至不可信端点 | TH-2 | P0 |
| SR-03 | 构建环境应在作业间完全隔离，不持久化状态 | TH-3, TH-4 | P0 |
| SR-04 | 构建环境的密钥（如 provenance 签名密钥）对使用方构建步骤不可访问 | TH-4 | P0 |
| SR-05 | 所有制品应携带可验证的签名和出处证明 | TH-5 | P1 |
| SR-06 | 构建执行器不应以特权模式运行，避免 Docker-in-Docker | TH-6 | P0 |
| SR-07 | CI/CD 令牌应遵循最小权限原则，默认拒绝跨项目访问 | TH-3 | P0 |
| SR-08 | 构建环境的网络出站应受白名单策略管控 | TH-2, TH-3 | P1 |
| SR-09 | 所有第三方 Action/依赖应固定到不可变引用（commit SHA 或 digest） | TH-2, TH-5 | P0 |
| SR-10 | 代码仓库的分支和标签应配置保护规则 | TH-3, TH-5 | P1 |
| SR-11 | 项目维护者（Maintainer / Committer）工作电脑应启用多因素认证和全盘加密 | TH-1 | P1 |
| SR-12 | 所有密钥应具备自动轮转和撤销机制 | TH-1, TH-2 | P1 |

---

## 4 两方安全职责

### 4.1 职责总览

| 安全领域 | 基础设施提供方 | 使用方 |
|---------|--------------|-------|
| 密钥管理 | 提供平台级密钥存储、OIDC 联邦、secret masking | 配置项目级密钥策略、环境作用域、轮换计划；要求开发团队使用个人密钥管理工具，禁止硬编码 |
| 构建环境隔离 | 强制临时执行器、容器安全基线、网络隔离 | 按信任边界分配 runner 池、配置 runner 策略；要求开发团队遵守构建环境使用规范 |
| 门禁与访问控制 | 提供分支保护、标签保护、Job Token 权限模型 | 配置 CODEOWNERS、审批关卡、最小权限；要求开发团队遵守分支保护规则，通过 PR 提交代码 |
| 制品完整性 | 生成 SLSA provenance、提供签名基础设施 | 配置制品签名、验证策略、SBOM 管理 |
| 监控与审计 | 提供审计日志、异常检测、合规报告 | 配置告警规则、定期审计权限和密钥 |
| 项目维护者终端安全 | 提供密钥扫描工具集成、安全培训资源 | 部署 pre-commit hooks、组织安全培训；要求项目维护者（Maintainer / Committer）启用 MFA、全盘加密、pre-commit 扫描 |

---

## 5 基础设施提供方最佳实践

### 5.1 构建环境隔离（对应 SR-03, SR-04, SR-06）

**建议要点**：

- 每次构建在独立的临时环境中执行，构建完成后环境立即销毁
- 构建步骤之间不可互相影响（包括并发构建和时序构建）
- 构建步骤不可访问平台的任何密钥（provenance 签名密钥、平台 service account 密钥等）
- 构建缓存仅允许纯内容寻址（content-addressable），防止缓存投毒
- 避免使用特权模式容器执行构建；提供无需 Docker daemon 的替代构建方案

**（a）强制临时执行器**

为所有构建任务提供临时执行器，每个作业完成后销毁实例：

```bash
# GitHub Actions 自托管 runner 注册为临时模式
./config.sh --url https://github.com/org/repo --token TOKEN --ephemeral
```

Kubernetes 环境下使用 actions-runner-controller 的 ephemeral 模式，或 GitLab/GitCode Kubernetes executor 自动管理 Pod 生命周期。

**（b）容器安全基线**

为构建容器施加安全约束：

```yaml
# GitLab/GitCode runner config.toml 安全基线
[[runners]]
  executor = "docker"
  [runners.docker]
    privileged = false
    disable_entrypoint_overwrite = true
    cap_drop = ["ALL"]
    security_opt = ["no-new-privileges:true"]
    network_mode = "bridge"
```

以非 root 用户执行构建，启用 `run_as_non_root: true`（Kubernetes）或 `--user=nonroot`（Docker）。

**（c）替代 Docker-in-Docker**

推荐 Kaniko、Buildah、BuildKit 等无 daemon 镜像构建方案，避免构建环境需要 privileged 权限：

```yaml
build:
  image:
    name: gcr.io/kaniko-project/executor:latest
    entrypoint: [""]
  script:
    - /kaniko/executor
        --context $CI_PROJECT_DIR
        --dockerfile Dockerfile
        --destination $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
```

**（d）SLSA L3+ 合规方向**

平台宜满足 SLSA Level 3 的 Isolated 要求，并逐步向 L4（Hermetic + 无网络访问）演进。构建控制面与用户构建步骤之间应有明确的安全边界。

**（e）GitCode / AtomGit 专项实践**

GitCode 基于 GitLab 技术栈，其 Runner 安全配置与 GitLab 一致。对于使用 GitCode 托管 runner 的场景：

- GitCode 托管 runner 采用临时 VM，每个作业完成后立即销毁，符合 SLSA L3 的 ephemeral 要求
- 确保自托管 runner 的 `config.toml` 中禁用 privileged 模式
- 在 GitCode 管理后台配置 runner 标签策略，按信任边界分配 runner 池

AtomGit 提供企业-项目-代码库-分支-目录五级权限控制，建议配置关键路径只读、防止强制 Push、绑定 GPG 签名、设置 Commit 校验等准入规则。

### 5.2 平台级密钥保护（对应 SR-02）

**建议要点**：

- 平台宜自动遮蔽（mask）所有已注册密钥的日志输出
- 平台提供的令牌（GITHUB_TOKEN、CI_JOB_TOKEN 等）宜遵循最小权限原则
- 建议提供短期 OIDC 令牌替代长期静态凭证
- 密钥存储宜使用专用密钥管理系统（Vault、KMS 等），避免明文存储

**（a）Secret Masking**

为所有已注册密钥启用日志遮蔽。GitHub Actions、GitLab 和 GitCode 均已内置此功能，建议确保组织级强制启用。`echo $SECRET` 等操作的输出应被自动替换为 `***`。

**（b）OIDC 联邦身份**

建议提供 OIDC 联邦认证能力，让流水线无需存储长期云凭证即可访问外部服务。GitHub Actions 和 GitLab 17.8+ 均已支持。

```yaml
# GitLab OIDC 示例
deploy_prod:
  id_tokens:
    AWS_ID_TOKEN:
      aud: https://gitlab.example.com
  script:
    - aws sts assume-role-with-web-identity
        --role-arn arn:aws:iam::123456789012:role/gitlab-deploy
        --role-session-name $CI_JOB_ID
        --web-identity-token $AWS_ID_TOKEN
  rules:
    - if: $CI_COMMIT_BRANCH == "main"
```

**（c）Job Token 默认拒绝**

建议将 CI/CD 作业令牌的跨项目权限从默认允许翻转为默认拒绝，每个跨项目操作需显式白名单授权。GitLab 17.8 已实施此策略。

**（d）GitCode / AtomGit 专项实践**

- GitCode（基于 GitLab）支持 CI/CD 变量的 protected 和 masked 属性，建议在组级别启用"默认保护"模式
- AtomGit 提供密钥和变量管理功能，建议在项目设置中配置环境变量作用域，避免流水线配置文件中硬编码敏感信息
- AtomGit 支持 GPG 签名验证，建议在组织级别推广签名提交

### 5.3 网络出口控制（对应 SR-08）

**建议要点**：

- 构建环境的出站网络访问宜限制到可信端点白名单
- 平台宜提供组织级的出站网络策略配置能力
- 对超出白名单的出站连接宜产生告警

**落地参考**：

- GitHub 生态：集成 StepSecurity Harden-Runner，通过 Policy Store 配置域名白名单，block 模式下所有未授权出站流量被丢弃
- GitLab/GitCode 生态：通过 runner 网络配置或安全组实现出站过滤
- 自建平台：通过 iptables/nftables 在 runner 宿主机层面实施白名单

```bash
# 出站白名单示例
iptables -A OUTPUT -d github.com -p tcp --dport 443 -j ACCEPT
iptables -A OUTPUT -d ghcr.io -p tcp --dport 443 -j ACCEPT
iptables -A OUTPUT -d registry.npmjs.org -p tcp --dport 443 -j ACCEPT
iptables -A OUTPUT -j DROP
```

**（a）GitCode / AtomGit 专项实践**

- GitCode 自托管 runner 建议通过宿主机防火墙配置出站白名单，仅允许访问可信的包管理仓库（如 npm、PyPI、maven 国内镜像）和平台 API 端点
- AtomGit 流水线中的敏感数据传输建议通过平台提供的加密通道，磁盘内容在容器外部始终以密文存储

### 5.4 制品完整性基础设施（对应 SR-05）

**建议要点**：

- 平台宜自动为构建制品生成 SLSA 出处证明（provenance）
- provenance 宜由平台可信控制面生成，使用平台管理的密钥签名
- provenance 对使用方构建步骤不可篡改（Non-falsifiable）
- 建议提供制品签名基础设施（如 Sigstore Cosign 集成）

**落地参考**：

集成 SLSA Provenance 生成器，为每个构建自动生成加密签名的出处证明：

```yaml
# SLSA Provenance 生成（GitHub）
provenance:
  needs: build
  uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v1.9.0
  with:
    build-artifacts: ${{ needs.build.outputs.artifacts }}
  permissions:
    id-token: write
    attestations: write
```

**（a）GitCode / AtomGit 专项实践**

- GitCode 制品仓库建议支持 Cosign 签名制品的上传和验证
- AtomGit 流水线建议集成制品签名步骤，在构建完成后自动对制品进行签名，并在部署环节强制验证签名
- 对于国内网络环境，可考虑自建 Sigstore 实例或使用 notary 作为替代签名方案

### 5.5 审计与合规（对应 SR-12）

**建议要点**：

- 平台宜记录所有 CI/CD 操作的审计日志（密钥变更、runner 注册、分支保护修改、provenance 生成等）
- 审计日志建议保留不少于 13 个月（SOC 2 最低要求）
- 建议提供 API 支持将审计日志导出至外部 SIEM 系统

**（a）GitCode / AtomGit 专项实践**

- GitCode（基于 GitLab）提供审计事件 API，支持导出 CI 变量变更、runner 注册、保护分支修改等事件至 SIEM
- AtomGit 建议配置审计日志保留策略，确保关键操作（密钥变更、权限变更、流水线配置修改）有完整审计跟踪

### 5.6 密钥泄露检测服务

**建议要点**：

- 平台宜提供仓库级和历史级的密钥扫描服务
- 发现泄露密钥后，建议自动通知密钥颁发方（如 AWS、Stripe、Slack）进行撤销
- 建议提供推送保护（Push Protection），在密钥进入仓库前拦截

**（a）GitCode / AtomGit 专项实践**

- GitCode 可利用 GitLab 的 Secret Detection CI 模板，在流水线中自动扫描密钥泄露
- AtomGit 建议在 Push 时启用密钥检测，阻止包含已知密钥模式的提交进入仓库
- 对于国内云服务（阿里云、腾讯云、华为云）的 Access Key，建议配置自定义检测规则

---

## 6 使用方最佳实践

### 6.1 密钥管理策略（对应 SR-01, SR-02, SR-12）

**建议要点**：

- 避免在代码仓库中硬编码任何密钥
- 所有项目密钥建议通过平台密钥管理机制注入
- 生产环境密钥建议绑定到受保护分支和特定环境，设置人工审批关卡
- 密钥建议具备自动轮换机制，静态云凭证应替换为 OIDC 联邦认证
- 任何已泄露的密钥应立即撤销并重置
- 使用方宜建立项目维护者密钥管理规范，要求项目维护者（Maintainer / Committer）禁止将个人密钥硬编码到源码中

**（a）环境作用域隔离**

将密钥绑定到特定环境和分支：

```yaml
# GitHub Actions 环境保护
jobs:
  deploy-staging:
    environment: staging      # 无需审批

  deploy-production:
    needs: deploy-staging
    environment: production   # 需要人工审批
```

**（b）GitLab / GitCode 变量安全基线**

GitLab/GitCode 17.8 支持组级"默认保护"模式，新建变量仅对受保护分支可见：

```yaml
# 通过 GraphQL API 审计变量安全配置
query {
  project(fullPath: "group/repo") {
    ciVariables {
      nodes { key protected masked environmentScope }
    }
  }
}
```

所有 `protected: false` 且 `masked: false` 的变量需审查。

**（c）密钥轮换机制**

为所有静态密钥建立轮换计划：

| 密钥类型 | 轮换频率 | 是否可替换为 OIDC |
|---------|---------|-------------------|
| 云平台 Access Key | 90 天 | 是，应优先替换 |
| 数据库密码 | 90 天 | 可通过 Vault 动态 secret |
| Git 仓库 Deploy Key | 180 天 | 视平台支持情况 |
| 第三方 SaaS Token | 90 天 | 视提供商支持情况 |
| npm/PyPI Publish Token | 180 天 | 是，npm Trusted Publishing 已支持 |

**（d）PR 构建密钥隔离**

外部贡献者的 Pull Request 构建不应访问任何项目密钥。GitHub Actions 对 fork 仓库默认不授予 `secrets`，此默认行为不应覆盖。

**（e）项目维护者密钥管理规范**

使用方宜建立面向项目维护者（Maintainer / Committer）的安全规范，要求：

- `.gitignore` 应包含 `.env`、`credentials.json`、`*.pem`、`*.key`、`config.yml`（含密钥时）等敏感文件模式
- 密钥通过环境变量或密钥管理工具注入，源码中仅引用变量名
- 一旦密钥被误提交至代码仓库，应立即撤销并重置，即使已从代码中删除
- 推荐使用 `dotenv` 模式：`cp .env.example .env`，实际 `.env` 文件不纳入版本控制

### 6.2 门禁与访问控制（对应 SR-07, SR-10）

**建议要点**：

- 所有 CI/CD 作业宜显式声明所需的最小权限
- 关键分支宜配置保护规则，要求代码审查通过后方可合并
- CI/CD 配置文件（workflow 文件、Dockerfile、runner 配置）的变更建议经过指定审查者批准
- 发布标签宜配置保护，防止未授权用户创建或修改
- 建议启用 MFA 强制策略，所有具有写权限的账号应启用多因素认证

**（a）最小权限声明**

```yaml
# GitHub Actions 最小权限
jobs:
  build:
    permissions:
      contents: read       # 仅读取源码
      packages: write      # 仅写入包仓库
```

避免使用 `permissions: write-all`。

**（b）CODEOWNERS 门禁**

```yaml
# .github/CODEOWNERS
# CI/CD 配置变更必须由安全团队审批
.github/workflows/    @security-team
Dockerfile             @security-team
.gitlab-ci.yml         @security-team
```

**（c）分支与标签保护**

- `main` 分支：要求 2 人代码审查 + CI 全部通过 + 签名提交（可选）
- 发布标签：仅允许 release bot 或指定维护者创建
- 监控所有工作流文件和标签的异常变更

**（d）MFA 强制策略**

在组织/组级别启用 MFA。GitLab、GitCode 和 GitHub 均支持此配置。定期（每季度）审计具有写权限的账号列表。

**（e）GitCode / AtomGit 专项实践**

- GitCode（基于 GitLab）支持分支保护规则和标签保护，建议配置防止强制 Push、绑定 GPG 签名、设置 Commit 校验等准入规则
- AtomGit 支持企业-项目-代码库-分支-目录五级权限控制，建议充分利用多级权限体系，为关键路径设置只读权限
- AtomGit 的 GPG 签名验证：提交者应将 GPG 公钥上传到 AtomGit 账户，平台使用自有密钥链验证签名，不访问公共密钥服务器

### 6.3 构建环境分配策略（对应 SR-03, SR-08）

**建议要点**：

- 不同信任等级的工作负载建议使用不同的 runner 池
- 不可信代码的 MR 测试建议运行在隔离的 runner 上，避免使用生产部署 runner
- Runner 标签建议对应信任边界，一个标签对应一个信任等级

**落地参考**：

```yaml
# GitLab/GitCode Runner 策略（平台管理员配置）
# .gitlab/runner-policy.yml
runners:
  - tag: "prod-deploy"
    allowed_projects: [group/backend-infra]
    require_protected_ref: true
    require_signed_commits: true

  - tag: "untrusted-mr"
    allowed_projects: [group/*]
    require_protected_ref: false
    job_timeout: 900
```

GitHub 环境下使用 Runner Groups 实现类似隔离。

**（a）GitCode / AtomGit 专项实践**

- GitCode 自托管 runner 建议按信任边界分组：生产部署 runner、测试 runner、MR 审查 runner 分别注册不同标签
- AtomGit 流水线建议配置不同的执行环境，敏感项目的构建环境与公共项目的构建环境隔离

### 6.4 依赖与配置安全（对应 SR-09）

**建议要点**：

- 所有第三方 Action 建议固定到完整的 commit SHA，避免使用可变标签（@v1、@main）
- 基础镜像建议按 digest 引用，避免使用 latest 等可变标签
- 锁定文件（package-lock.json、Pipfile.lock 等）应纳入版本控制
- 定期审计第三方 Action 和依赖的使用情况，移除未使用或不维护的组件

**落地参考**：

```yaml
# 安全：固定到 commit SHA
- uses: actions/checkout@11bd71901bbe5b5...

# 不安全：可变标签
- uses: actions/checkout@v4
```

```dockerfile
# 安全：digest 引用
FROM node:20-alpine@sha256:abc123def456...
RUN npm ci --ignore-scripts

# 不安全：可变标签
FROM node:20-alpine
```

建议配置 GitHub allowed-actions 策略，限制可使用的 Action 来源为组织内部或预先批准的发布者。

**（a）GitCode / AtomGit 专项实践**

- GitCode 流水线中引用的外部脚本和工具建议固定到具体版本，避免使用 latest 标签
- AtomGit 的 CI/CD 配置中，所有外部依赖和工具建议使用完整版本号或 commit SHA 引用
- 对于国内镜像源（如阿里云 npm 镜像、清华 PyPI 镜像），建议验证镜像完整性并固定镜像地址

### 6.5 制品安全（对应 SR-05）

**建议要点**：

- 构建完成后建议对制品签名（Cosign 或等效工具）
- 部署环节建议验证制品签名，未签名制品不应部署
- 建议生成 SBOM（SPDX 或 CycloneDX 格式）并附加到已签名制品
- 制品镜像建议使用 commit SHA 而非 latest 等可变标签进行标记

**落地参考**：

```yaml
# 制品签名
- name: Sign Image
  run: |
    cosign sign --yes \
      ghcr.io/${{ github.repository }}@${{ steps.build.outputs.digest }}
```

部署环节通过 Kyverno/OPA Gatekeeper 强制验证签名：

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signatures
spec:
  validationFailureAction: Enforce
  rules:
    - name: verify-cosign-signature
      match:
        any:
          - resources:
              kinds: ["Pod"]
      verifyImages:
        - imageReferences: ["ghcr.io/myorg/*"]
          attestors:
            - entries:
                - keyless:
                    issuer: "https://token.actions.githubusercontent.com"
                    subject: "https://github.com/myorg/*"
```

**（a）GitCode / AtomGit 专项实践**

- GitCode 制品仓库建议配置制品签名验证策略，仅允许已签名制品发布
- AtomGit 流水线建议在构建完成后自动生成 SBOM，并随制品一起发布
- 对于容器镜像，应使用 commit SHA 标记镜像标签，避免在生产环境使用 latest 标签

### 6.6 安全监控（对应 SR-12）

**建议要点**：

- 建议集成 OpenSSF Scorecard 到 CI 流程，持续评估仓库安全评分
- 建议集成 SCA（Snyk/Dependabot）、SAST（SonarQube）工具到流水线
- 建议配置安全告警规则，对 Scorecard 评分下降、新增漏洞、异常权限变更等发出告警
- 建议定期（每季度）审计所有项目密钥、权限和 runner 配置

### 6.7 项目维护者终端安全管理（对应 SR-01, SR-11）

**建议要点**：

- 使用方宜建立面向项目维护者（Maintainer / Committer）的安全实践规范，要求项目维护者（Maintainer / Committer）禁止将任何个人密钥硬编码到源码中
- 使用方宜要求项目维护者（Maintainer / Committer）的工作电脑启用全盘加密和自动锁屏
- 使用方宜要求项目维护者（Maintainer / Committer）的代码托管平台账号启用 MFA
- 使用方宜在所有代码仓库中配置 pre-commit hook 进行密钥扫描
- 使用方宜要求项目维护者（Maintainer / Committer）的所有代码变更通过 PR/MR 提交，禁止直接推送到受保护分支

**（a）Pre-commit 密钥扫描**

使用方宜在所有代码仓库中配置 pre-commit hook：

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.30.1
    hooks:
      - id: gitleaks

  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v5.0.0
    hooks:
      - id: detect-private-key
      - id: check-added-large-files
```

> 注意：本地 pre-commit hooks 可被 `git commit --no-verify` 绕过。CI 流水线的密钥扫描门控是必要的补充防线。

**（b）项目维护者安全基线**

使用方宜建立项目维护者（Maintainer / Committer）安全基线要求：

- 工作电脑启用全盘加密（FileVault / BitLocker / LUKS）
- 自动锁屏（5 分钟无操作即锁定）
- SSH 私钥使用密码保护，优先使用硬件安全密钥
- 本地密钥文件权限设置为仅本人可读（chmod 600）
- 开发工具配置文件中不得存储明文口令

**（c）安全提交规范**

- 所有代码变更通过 Pull Request / Merge Request 提交
- 签名提交（GPG 或 SSH 签名），尤其对受保护分支
- 提交信息不得包含密钥、Token 或内部系统地址

**（d）GitCode / AtomGit 专项实践**

- GitCode 仓库建议配置 `.gitignore` 模板，自动排除敏感文件模式
- AtomGit 建议推广 GPG 签名提交，要求项目维护者（Maintainer / Committer）上传 GPG 公钥至平台账户
- AtomGit 支持提交者邮箱校验，建议确保提交者邮箱与平台注册邮箱一致

---

## 7 安全检测与响应

### 7.1 多层检测体系

| 检测层 | 检测时机 | 检测内容 | 工具 |
|-------|---------|---------|------|
| 项目维护者本地 | 代码提交前 | 硬编码密钥、私钥文件 | Gitleaks, TruffleHog, git-secrets |
| 代码仓库 | Push 时 | 已知密钥模式、高熵随机字符串 | GitHub Push Protection, GitGuardian, GitCode Secret Detection |
| CI 流水线 | PR/MR 合并前 | 密钥泄露、依赖漏洞、配置错误 | Snyk, SonarQube, Checkov, OpenSSF Scorecard |
| 构建执行时 | 运行时 | 异常出站连接、文件篡改、进程异常 | Harden-Runner, 专用 EDR Agent |
| 制品仓库 | 发布/拉取时 | 签名验证、provenance 验证 | Cosign verify, Kyverno |
| 平台审计 | 持续 | 权限变更、异常登录、密钥变更 | 审计日志 + SIEM |

### 7.2 告警响应流程

- **P0 告警（密钥泄露确认）**：建议在 2 小时内完成密钥撤销，24 小时内完成事件分析和报告
- **P1 告警（异常构建行为）**：建议在 4 小时内确认是否为恶意行为，必要时暂停受影响项目的 CI/CD 流水线
- **P2 告警（合规偏差）**：建议在下一个工作日内修复，记录至合规跟踪系统

### 7.3 事件响应

当发生密钥泄露或制品污染事件时，建议按以下步骤处理：

1. 立即撤销所有可能被泄露的密钥
2. 暂停受影响项目和关联项目的 CI/CD 流水线
3. 审查 Git 历史记录，确认泄露范围
4. 使用 `git filter-repo` 或 BFG Repo Cleaner 清理 Git 历史中的密钥（注意：此操作会重写历史，需通知所有协作者）
5. 审查被泄露密钥对应服务的访问日志，确认是否已被利用
6. 编写事件报告，更新安全策略防止复发

---

## 8 安全成熟度等级

本实践指南定义四个安全成熟度等级，供组织评估自身状态并制定改进路径：

### Level 1 — 基础防护

- 所有仓库配置 pre-commit 密钥扫描（Gitleaks/TruffleHog）
- 所有密钥从代码仓库中清除，使用平台密钥管理
- CI/CD 作业显式声明 permissions（不使用 write-all）
- 关键分支配置保护规则
- 项目维护者（Maintainer / Committer）工作电脑启用全盘加密

### Level 2 — 增强防护

- 启用 Push Protection 和 Secret Scanning
- 静态云凭证替换为 OIDC 联邦认证
- 不同信任等级的工作负载使用不同 runner 池
- 集成 OpenSSF Scorecard 作为 CI 门控
- 所有第三方 Action 固定到 commit SHA
- 项目维护者（Maintainer / Committer）账号强制 MFA

### Level 3 — 纵深防御

- 构建环境达到 SLSA L3 合规（临时隔离 + 不可伪造 provenance）
- 制品签名（Cosign）+ 部署环节强制验证
- 构建环境出站网络白名单控制
- SBOM 生成并附加到制品
- 所有维护者启用硬件 MFA
- 项目维护者（Maintainer / Committer）终端安全基线全面落地

### Level 4 — 全面安全

- SLSA L4 合规（密封构建 + 无网络访问 + 可复现构建）
- 硬件级环境证明（TPM/TEE）
- 运行时安全代理（EDR for CI）全覆盖
- 自动化合规审计与证据收集
- 定期供应链攻击演练

---

## 9 名词解释

### 9.1 RFC 2119 关键字定义

本实践指南中使用的辅助动词遵循 RFC 2119（[https://www.rfc-editor.org/rfc/rfc2119](https://www.rfc-editor.org/rfc/rfc2119)）的定义。各动词的含义如下：

| 关键字 | 含义 |
|-------|------|
| **MUST** / **必须** | 表示绝对的约束或要求，没有例外。本指南仅在引用外部标准的硬性约束（如 SLSA L3 的技术定义）时使用 |
| **MUST NOT** / **禁止** | 表示绝对的禁止。本指南仅在引用外部标准的硬性约束时使用 |
| **SHOULD** / **应** | 表示在特定场景下推荐的实践，但允许在充分理由下偏离。偏离时需记录原因并评估风险 |
| **SHOULD NOT** / **不应** | 表示在特定场景下不推荐的行为。不推荐行为需记录原因并评估风险 |
| **MAY** / **可** | 表示允许的选择，不构成推荐也不构成禁止 |
| **RECOMMENDED** / **推荐** | 同 SHOULD，表示强烈建议但非强制 |
| **OPTIONAL** / **可选** | 表示该功能或实践可由实施方自行决定是否采用 |

### 9.2 术语表

| 术语 | 定义 |
|------|------|
| **CI/CD** | 持续集成（Continuous Integration）与持续交付/部署（Continuous Delivery/Deployment），自动化构建、测试和发布软件的流水线 |
| **Runner / 执行器** | CI/CD 平台中负责执行构建作业的运行环境，可以是物理机、虚拟机或容器 |
| **制品（Artifact）** | 构建过程中产生的输出物，如容器镜像、二进制包、SBOM 等 |
| **Provenance / 出处证明** | 描述一个制品如何被构建的元数据，包含源码地址、构建配置、构建环境等信息，用于建立制品的可追溯性 |
| **SBOM（Software Bill of Materials）** | 软件物料清单，记录制品中包含的所有组件及其版本信息，用于漏洞影响范围评估 |
| **OIDC（OpenID Connect）** | 基于 OAuth 2.0 的身份认证协议，允许 CI/CD 流水线无需长期存储密钥即可获取云平台临时访问凭证 |
| **Secret Masking / 密钥遮蔽** | CI/CD 平台自动将日志输出中的已注册密钥替换为 `***`，防止密钥通过日志泄露 |
| **Cosign** | Sigstore 项目提供的容器镜像签名工具，支持基于 OIDC 的无密钥签名（Keyless Signing） |
| **SLSA（Supply-chain Levels for Software Artifacts）** | 由 OpenSSF 主导的软件供应链安全框架，定义了从 L1 到 L4 四个成熟度等级，L3 要求构建在隔离环境中执行并生成不可伪造的出处证明 |
| **OpenSSF Scorecard** | OpenSSF 提供的自动化工具，评估开源仓库的安全实践水平（如依赖固定、令牌权限、分支保护等），输出 0-10 分的评分 |
| **Pre-commit Hook** | 在 `git commit` 执行前自动运行的脚本，可用于在代码提交前扫描密钥泄露等安全问题 |
| **CODEOWNERS** | Git 仓库中定义的文件，指定特定目录或文件的变更审查负责人，用于强制关键配置变更经过指定人员审批 |
| **ephemeral / 临时执行器** | 仅在单个作业期间存在、完成后立即销毁的运行环境，防止作业间状态残留导致的安全风险 |
| **Hermetic Build / 密封构建** | 构建步骤在无网络访问的可信控制面中执行，所有依赖预先拉取并锁定，构建过程与外部环境完全隔离 |
| **Content-addressable / 内容寻址** | 缓存机制中通过文件内容的哈希值作为缓存键，而非文件名或路径，防止缓存内容被恶意替换 |
| **Push Protection / 推送保护** | 代码托管平台在 Push 操作时自动扫描代码内容，若检测到已知密钥模式则拒绝推送 |
| **MFA / 多因素认证** | Multi-Factor Authentication，要求用户提供两种以上身份验证因子（如密码 + 硬件安全密钥）才能完成登录 |
| **TPM / TEE** | Trusted Platform Module（可信平台模块）和 Trusted Execution Environment（可信执行环境），提供硬件级别的环境完整性证明和隔离 |
| **EDR** | Endpoint Detection and Response（端点检测与响应），在终端设备上监控异常行为并自动响应的安全系统 |

---

## 10 附录

### 10.1 关键工具清单

| 用途 | 推荐工具 | 适用角色 |
|------|---------|---------|
| 密钥集中管理 | HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, 阿里云 KMS | 提供方 / 使用方 |
| 本地密钥扫描 | Gitleaks, TruffleHog, detect-secrets, git-secrets | 使用方 |
| 平台密钥扫描 | GitHub Secret Scanning, GitGuardian, GitLab/GitCode Secret Detection | 提供方 / 使用方 |
| OIDC 联邦认证 | GitHub OIDC to Cloud, GitLab/GitCode id_tokens | 提供方 / 使用方 |
| 出站网络控制 | StepSecurity Harden-Runner, Depot egress filtering | 使用方 |
| 制品签名 | Sigstore Cosign, Notation, 阿里云容器镜像签名 | 提供方 / 使用方 |
| SLSA Provenance | slsa-github-generator, SLSA verifier | 提供方 / 使用方 |
| SBOM 生成 | Syft, Anchore sbom-action, Trivy | 使用方 |
| 安全评估 | OpenSSF Scorecard | 使用方 |
| 依赖漏洞扫描 | Snyk, Dependabot, Trivy, 阿里云镜像安全扫描 | 使用方 |
| IaC 配置扫描 | Checkov, tfsec | 使用方 |
| 镜像漏洞扫描 | Trivy, Grype, 阿里云容器镜像扫描 | 使用方 |
| 准入控制器 | Kyverno, OPA Gatekeeper | 使用方 |

### 10.2 密钥分类与保护要求

| 密钥类型 | 示例 | 泄露影响 | 保护要求 | 建议轮换频率 |
|---------|------|---------|---------|------------|
| 基础设施环境口令 | 云平台 IAM Key, K8s Service Account Token, 数据库密码 | 跨所有项目的基础设施控制权 | 平台 KMS 存储，仅通过 OIDC/Vault 注入 | 90 天（应优先替换为 OIDC） |
| Git 仓库口令 | Deploy Key, Personal Access Token, SSH Key | 代码仓库读写权限 | 平台密钥管理，MFA 保护，IP 白名单 | 180 天 |
| CI/CD 令牌 | GITHUB_TOKEN, CI_JOB_TOKEN, Runner Registration Token | 跨项目访问、密钥访问、制品推送 | 最小权限声明，默认拒绝跨项目 | 每次作业自动轮换 |
| 项目维护者个人口令 | 公司邮箱密码, VPN 密码, 内部系统账号 | 内部系统访问权 | MFA + 密码管理器 + 全盘加密 | 90 天 |
| 项目维护者工作电脑口令 | 电脑登录密码, SSH 私钥, GPG 密钥 | 设备级访问权，可解密本地存储 | 硬件安全密钥 + 全盘加密 + 自动锁屏 | 180 天 |
| 第三方服务密钥 | OpenAI API Key, Stripe Key, Slack Token, 国内云服务 API Key | 计费、数据访问、服务控制权 | 集中管理 + 环境变量注入 + 限额配置 | 90 天 |

### 10.3 配置检查清单

#### 基础设施提供方

- [ ] 所有构建执行器强制为临时模式
- [ ] 构建容器禁用 privileged 模式，丢弃所有 capabilities
- [ ] 提供 OIDC 联邦认证能力
- [ ] 提供 Push Protection 和 Secret Scanning
- [ ] 提供 SLSA Provenance 自动生成
- [ ] 提供 CI/CD 令牌最小权限模型（默认拒绝）
- [ ] 审计日志保留 13 个月以上
- [ ] 提供出站网络策略配置接口
- [ ] GitCode / AtomGit 专项：配置 runner 标签策略和五级权限控制

#### 使用方

- [ ] 所有 CI 作业显式声明 permissions
- [ ] 关键分支配置保护规则（代码审查 + CI 通过）
- [ ] 所有第三方 Action 固定到 commit SHA
- [ ] 基础镜像按 digest 引用
- [ ] 静态云凭证替换为 OIDC
- [ ] 不同信任等级工作负载使用不同 runner
- [ ] 制品签名 + 部署环节验证
- [ ] 集成 OpenSSF Scorecard CI 门控
- [ ] 密钥按环境作用域隔离，生产环境需人工审批
- [ ] CODEOWNERS 配置覆盖 CI/CD 配置文件
- [ ] 所有仓库配置 pre-commit 密钥扫描
- [ ] 项目维护者（Maintainer / Committer）工作电脑启用全盘加密 + 自动锁屏
- [ ] 所有代码托管账号启用 MFA
- [ ] GitCode / AtomGit 专项：配置 GPG 签名验证和 Commit 校验
