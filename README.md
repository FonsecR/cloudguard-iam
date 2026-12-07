<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=rect&color=0:0a0d14,50:7b2cbf,100:ff2e63&height=140&text=CloudGuard-IAM&fontSize=46&fontColor=ffffff&fontAlign=50&fontAlignY=50" />
</p>

<p align="center">
  <b>Enterprise AWS IAM Privilege Escalation &amp; Blast Radius Auditor.</b><br>
  Live AWS &amp; LocalStack · Offline IAM JSON &amp; Terraform Plan · 19 Vetores · Rich Attack Trees · SARIF 2.1.0 &amp; JSON.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/vers%C3%A3o-1.0.0-7b2cbf?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/AWS%20IAM-19%20vetores-FF9900?style=flat-square&logo=amazonwebservices&logoColor=white" />
  <img src="https://img.shields.io/badge/output-SARIF%202.1.0%20%7C%20JSON-3ddc97?style=flat-square" />
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-0284c7?style=flat-square" />
</p>

<p align="center">
  <img src="docs/demo.gif" width="840" alt="Demonstração real do CloudGuard-IAM: tabela executiva Rich, Attack Path Trees, Blast Radius e relatório HTML" /><br>
  <sub>Execução real: <code>cloudguard-iam scan offline</code> → Rich Attack Trees &amp; Blast Radius → relatório HTML no <code>pentest-reporter</code> (<a href="docs/demo.mp4">MP4 720p</a> · <a href="docs/showcase.svg">SVG vetorial</a>)</sub>
</p>

---

## 🎯 Problema Corporativo Resolvido

Scanners básicos de AWS IAM apenas procuram por `AdministratorAccess` anexado diretamente, deixando passar **Shadow Admins** criados por combinações tóxicas de permissões (`iam:PassRole` + `lambda:CreateFunction`, `iam:CreatePolicyVersion`, cadeias transitivas de `sts:AssumeRole`) e gerando fadiga de falsos positivos ao ignorar `Explicit Deny`, `PermissionsBoundary` e blocos `Condition`.

O **CloudGuard-IAM** constrói o grafo efetivo de identidades respeitando a precedência real da AWS (**Explicit Deny > Permissions Boundary > Explicit Allow**), identifica **19 vetores reais de escalonamento**, calcula o **Blast Radius (0–100)** de cada identidade e gera recomendações acionáveis de *Least Privilege*.

---

## 🏗️ Arquitetura

```mermaid
flowchart LR
  subgraph Connectors
    A["AWSLiveConnector (boto3 / LocalStack)"]
    B["OfflineParser (GAAD JSON / Terraform Plan)"]
  end
  subgraph Core["Core Engine"]
    C["Policy Evaluator (Deny > Boundary > Condition)"]
    D["Rule Engine (18 vetores IAM/PassRole)"]
    E["Identity Graph (AssumeRole Chains + Blast Radius)"]
  end
  subgraph Reporters
    F["Rich Console (Table + Attack Tree)"]
    G["JSON / SARIF 2.1.0 (CI/CD)"]
    H["pentest-reporter YAML"]
  end
  A --> C
  B --> C
  C --> D --> F
  C --> E --> F
  D --> G
  E --> G
  D --> H
```

---

## ✨ Recursos Principais

- **Modo Live / Lab (`scan live`)**: coleta paginada e concorrente (`ThreadPoolExecutor`) via `boto3` com retry adaptativo (*exponential backoff*), suporte a `--endpoint-url` (LocalStack offline) e tolerância a `AccessDenied` com flag `partial_visibility`.
- **Modo Offline / IaC (`scan offline`)**: analisa `aws iam get-account-authorization-details`, planos do Terraform (`terraform show -json`) ou snapshots nativos sem precisar de credenciais ativas.
- **19 Vetores Reais de Escalonamento**: `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `Attach{User,Group,Role}Policy`, `Put{User,Group,Role}Policy`, `AddUserToGroup`, `UpdateAssumeRolePolicy`, `CreateAccessKey`, `Create/UpdateLoginProfile`, `PassRole` + Lambda/EC2/CloudFormation/Glue, `Lambda UpdateFunctionCode` e `AssumeRoleChain` multi-hop com proteção contra ciclos.
- **Zero Falsos Positivos Bobos**: avalia `Explicit Deny`, `PermissionsBoundary`, `NotAction`, `Resource` e condições como `iam:PassedToService`.
- **Saídas Corporativas**: terminal executivo (`Rich` table + `Rich Tree`), **JSON** estruturado, **SARIF 2.1.0** (GitHub Code Scanning) e **YAML** compatível com [`FonsecR/pentest-reporter`](https://github.com/FonsecR/pentest-reporter).
- **Security by Design**: validação de endpoint URL e tamanho máximo de arquivo, redação automática de credenciais em logs estruturados (`stderr`), sem sujar pipes `stdout`.

---

## 🚀 Instalação

### Ambiente virtual (recomendado)
```bash
git clone https://github.com/FonsecR/cloudguard-iam.git
cd cloudguard-iam
python -m venv .venv
source .venv/bin/activate  # Windows: .\.venv\Scripts\activate
pip install .
```

### Docker
```bash
docker build -t cloudguard-iam .
docker run --rm -v "$(pwd)/examples:/data:ro" cloudguard-iam scan offline /data/aws-iam-snapshot.json
```

---

## ⚡ Uso via CLI

### 1. Análise Offline (AWS JSON ou Terraform Plan)
```bash
# Snapshot IAM (aws iam get-account-authorization-details)
cloudguard-iam scan offline examples/aws-iam-snapshot.json

# Plano do Terraform (terraform show -json tfplan)
cloudguard-iam scan offline examples/terraform-plan.json

# CI/CD: gerar SARIF 2.1.0 + falhar build se houver achado CRITICAL
cloudguard-iam scan offline examples/aws-iam-snapshot.json \
  --sarif-out cloudguard.sarif \
  --json-out cloudguard.json \
  --fail-on CRITICAL

# Integrar com o FonsecR/pentest-reporter
cloudguard-iam scan offline examples/aws-iam-snapshot.json --export-yaml iam-findings.yaml
pentest-reporter iam-findings.yaml --theme light --open
```

### 2. Análise Live (AWS ou LocalStack)
```bash
# Conta AWS real (perfil read-only)
cloudguard-iam scan live --profile audit-ro --region us-east-1

# Laboratório 100% offline com LocalStack
cloudguard-iam scan live --endpoint-url http://localhost:4566
```

### 3. Listar todas as regras suportadas
```bash
cloudguard-iam rules
```

---

## 🧪 Laboratório Reproduzível (LocalStack + Docker)

O repositório inclui um ambiente completo simulando uma conta AWS com **2 identidades seguras** (`readonly-auditor` e `bounded-dev` bloqueado por `PermissionsBoundary`) e **4 cenários reais de escalonamento**:

1. `dev-lambda-user` → `iam:PassRole` + `lambda:CreateFunction` → `prod-deploy-role` (`AdministratorAccess`)
2. `ci-policy-bot` → `iam:CreatePolicyVersion` + `iam:SetDefaultPolicyVersion`
3. `support-ops` → `sts:AssumeRole` → `staging-ops-role` → `sts:AssumeRole` → `prod-admin-role` (cadeia 2-hop)
4. `iam-helpdesk` → `iam:AttachUserPolicy` + `iam:UpdateLoginProfile`

```bash
docker compose up -d
python lab/setup_lab.py

# Executar auditoria contra o LocalStack
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test \
  cloudguard-iam scan live --endpoint-url http://localhost:4566
```

---

## ✅ Testes Automatizados

```bash
pip install -e ".[dev]"
pytest -v
```

## ⚠️ Aviso

Ferramenta de **auditoria defensiva e análise de postura Cloud Security** (somente leitura) voltada para ambientes AWS próprios ou autorizados.

---

<p align="center">Feito por <a href="https://github.com/FonsecR">Renato Fonseca</a> · Cloud Security &amp; AppSec</p>
