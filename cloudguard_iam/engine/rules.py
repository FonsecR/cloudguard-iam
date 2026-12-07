"""Catalog of 18 real-world AWS IAM privilege escalation detection rules."""

from __future__ import annotations

from dataclasses import dataclass, field

from cloudguard_iam.models import Severity


@dataclass(frozen=True)
class EscalationRule:
    rule_id: str
    title: str
    severity: Severity
    cvss: float
    required_actions: tuple[str, ...]
    cwe: str = "CWE-269"
    passed_to_service: str | None = None
    description: str = ""
    impact: str = ""
    remediation: str = ""
    least_privilege_snippet: dict = field(default_factory=dict)


ESCALATION_RULES: tuple[EscalationRule, ...] = (
    EscalationRule(
        rule_id="CG-IAM-001",
        title="CreateNewPolicyVersion (Self-Escalation via Managed Policy)",
        severity="CRITICAL",
        cvss=9.6,
        required_actions=("iam:CreatePolicyVersion",),
        description="A identidade pode criar uma nova versão de política gerenciada definindo-a como padrão (SetAsDefault=true) com permissões administrativas (*:*).",
        impact="Escalonamento direto para privilégios de administrador na conta AWS sem aprovação ou trilha de mudança.",
        remediation="Remover iam:CreatePolicyVersion de identidades operacionais; gerenciar versões de política exclusivamente via pipeline IaC revisado.",
        least_privilege_snippet={"Effect": "Deny", "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], "Resource": "*"},
    ),
    EscalationRule(
        rule_id="CG-IAM-002",
        title="SetExistingDefaultPolicyVersion (Rollback to Privileged Policy)",
        severity="HIGH",
        cvss=8.8,
        required_actions=("iam:SetDefaultPolicyVersion",),
        description="A identidade pode ativar versões antigas de políticas gerenciadas que possuam permissões mais amplas.",
        impact="Restauração de privilégios previamente revogados em políticas anexadas à própria identidade ou a terceiros.",
        remediation="Revogar iam:SetDefaultPolicyVersion e excluir versões antigas obsoletas de políticas IAM.",
        least_privilege_snippet={"Effect": "Deny", "Action": "iam:SetDefaultPolicyVersion", "Resource": "*"},
    ),
    EscalationRule(
        rule_id="CG-IAM-003",
        title="AttachUserPolicy (Direct Policy Attachment to User)",
        severity="CRITICAL",
        cvss=9.6,
        required_actions=("iam:AttachUserPolicy",),
        description="A identidade pode anexar políticas gerenciadas (como AdministratorAccess) a usuários IAM, incluindo a si mesma.",
        impact="Comprometimento total da conta AWS por auto-atribuição de política administrativa.",
        remediation="Remover iam:AttachUserPolicy ou aplicar PermissionsBoundary + Condition restringindo iam:PolicyARN.",
        least_privilege_snippet={"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "arn:aws:iam::ACCOUNT:user/app-*", "Condition": {"ArnEquals": {"iam:PolicyARN": "arn:aws:iam::ACCOUNT:policy/approved-*"}}},
    ),
    EscalationRule(
        rule_id="CG-IAM-004",
        title="AttachGroupPolicy (Escalation via Group Membership)",
        severity="CRITICAL",
        cvss=9.3,
        required_actions=("iam:AttachGroupPolicy",),
        description="A identidade pode anexar políticas privilegiadas a grupos IAM dos quais faz parte.",
        impact="Todos os membros do grupo (incluindo o atacante) herdam imediatamente privilégios administrativos.",
        remediation="Restringir iam:AttachGroupPolicy apenas à role de automação de IAM sob controle de mudança.",
    ),
    EscalationRule(
        rule_id="CG-IAM-005",
        title="AttachRolePolicy (Escalation via Assumable Role)",
        severity="CRITICAL",
        cvss=9.6,
        required_actions=("iam:AttachRolePolicy",),
        description="A identidade pode anexar AdministratorAccess a uma role que ela já consegue assumir.",
        impact="Elevação imediata para administrador completo via sts:AssumeRole na role modificada.",
        remediation="Restringir iam:AttachRolePolicy por ARN de role específica e exigir PermissionsBoundary obrigatório.",
    ),
    EscalationRule(
        rule_id="CG-IAM-006",
        title="PutUserPolicy (Inline Admin Policy Injection on User)",
        severity="CRITICAL",
        cvss=9.6,
        required_actions=("iam:PutUserPolicy",),
        description="A identidade pode criar ou sobrescrever políticas inline diretamente em usuários IAM com Action:* e Resource:*.",
        impact="Escalonamento imediato para administrador sem alterar políticas gerenciadas monitoradas.",
        remediation="Substituir políticas inline por políticas gerenciadas versionadas e revogar iam:PutUserPolicy.",
    ),
    EscalationRule(
        rule_id="CG-IAM-007",
        title="PutGroupPolicy (Inline Admin Policy Injection on Group)",
        severity="CRITICAL",
        cvss=9.3,
        required_actions=("iam:PutGroupPolicy",),
        description="A identidade pode injetar uma política inline com permissões totais em um grupo IAM.",
        impact="Concessão silenciosa de privilégios administrativos para membros do grupo.",
        remediation="Remover iam:PutGroupPolicy e bloquear políticas inline via SCP.",
    ),
    EscalationRule(
        rule_id="CG-IAM-008",
        title="PutRolePolicy (Inline Admin Policy Injection on Role)",
        severity="CRITICAL",
        cvss=9.6,
        required_actions=("iam:PutRolePolicy",),
        description="A identidade pode adicionar uma política inline administrativa a qualquer role no escopo de Resource.",
        impact="Comprometimento total da conta ao assumir a role modificada.",
        remediation="Revogar iam:PutRolePolicy fora de pipelines de infraestrutura com aprovação obrigatória.",
    ),
    EscalationRule(
        rule_id="CG-IAM-009",
        title="AddUserToGroup (Self-Addition to Privileged Group)",
        severity="HIGH",
        cvss=8.8,
        required_actions=("iam:AddUserToGroup",),
        description="A identidade pode adicionar usuários (inclusive a si mesma) a grupos privilegiados como Admins ou Security.",
        impact="Herança imediata de todas as políticas anexadas ao grupo privilegiado.",
        remediation="Escopar Resource em iam:AddUserToGroup apenas a grupos de baixo privilégio (ex.: arn:aws:iam::ACCOUNT:group/dev-*).",
    ),
    EscalationRule(
        rule_id="CG-IAM-010",
        title="UpdateAssumeRolePolicy (Trust Policy Hijack)",
        severity="CRITICAL",
        cvss=9.6,
        required_actions=("iam:UpdateAssumeRolePolicy",),
        description="A identidade pode reescrever a Trust Policy de uma role privilegiada para permitir que ela mesma execute sts:AssumeRole.",
        impact="Apropriação direta de qualquer role administrativa da conta, contornando restrições de confiança.",
        remediation="Remover iam:UpdateAssumeRolePolicy de identidades comuns e monitorar eventos no CloudTrail.",
    ),
    EscalationRule(
        rule_id="CG-IAM-011",
        title="CreateAccessKey (Credential Minting for Other Users)",
        severity="HIGH",
        cvss=8.8,
        required_actions=("iam:CreateAccessKey",),
        description="A identidade pode gerar chaves programáticas (Access Key) para outros usuários IAM privilegiados.",
        impact="Acesso programático completo com as permissões de qualquer usuário alvo na conta.",
        remediation="Restringir Resource para arn:aws:iam::ACCOUNT:user/${aws:username} se autoatendimento for necessário.",
        least_privilege_snippet={"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "arn:aws:iam::ACCOUNT:user/${aws:username}"},
    ),
    EscalationRule(
        rule_id="CG-IAM-012",
        title="CreateLoginProfile (Console Password Creation for Other Users)",
        severity="HIGH",
        cvss=8.5,
        required_actions=("iam:CreateLoginProfile",),
        description="A identidade pode criar acesso ao Console AWS com senha definida para usuários que ainda não possuem LoginProfile.",
        impact="Tomada de conta de usuários de serviço/automação privilegiados via Console AWS.",
        remediation="Restringir iam:CreateLoginProfile apenas à role de onboarding administrativo com MFA obrigatório.",
    ),
    EscalationRule(
        rule_id="CG-IAM-013",
        title="UpdateLoginProfile (Console Password Reset on Privileged Users)",
        severity="HIGH",
        cvss=8.8,
        required_actions=("iam:UpdateLoginProfile",),
        description="A identidade pode redefinir a senha de console de outros usuários IAM sem conhecer a senha atual.",
        impact="Sequestro de contas privilegiadas sem MFA configurado.",
        remediation="Escopar Resource para ${aws:username} e impor MFA obrigatório em todas as contas com acesso ao console.",
        least_privilege_snippet={"Effect": "Allow", "Action": "iam:UpdateLoginProfile", "Resource": "arn:aws:iam::ACCOUNT:user/${aws:username}"},
    ),
    EscalationRule(
        rule_id="CG-IAM-014",
        title="PassRole + Lambda CreateFunction & Invoke (Serverless Privilege Escalation)",
        severity="CRITICAL",
        cvss=9.4,
        required_actions=("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
        passed_to_service="lambda.amazonaws.com",
        description="A identidade pode passar uma role privilegiada para uma nova função AWS Lambda e invocá-la para executar código arbitrário no contexto dessa role.",
        impact="Execução de chamadas administrativas na AWS usando as credenciais temporárias da role passada.",
        remediation="Restringir iam:PassRole a ARNs específicos de execução (não *) e adicionar Condition StringEquals iam:PassedToService=lambda.amazonaws.com.",
        least_privilege_snippet={"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::ACCOUNT:role/lambda-app-exec-*", "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}},
    ),
    EscalationRule(
        rule_id="CG-IAM-015",
        title="Lambda UpdateFunctionCode (Code Execution in Existing Privileged Lambda)",
        severity="HIGH",
        cvss=8.6,
        required_actions=("lambda:UpdateFunctionCode",),
        description="A identidade pode substituir o código de funções Lambda existentes que já rodam com roles privilegiadas.",
        impact="Execução de código com os privilégios da Execution Role da Lambda alvo na próxima invocação.",
        remediation="Restringir lambda:UpdateFunctionCode ao ARN das funções do próprio serviço/time.",
    ),
    EscalationRule(
        rule_id="CG-IAM-016",
        title="PassRole + EC2 RunInstances (Instance Profile Escalation)",
        severity="CRITICAL",
        cvss=9.1,
        required_actions=("iam:PassRole", "ec2:RunInstances"),
        passed_to_service="ec2.amazonaws.com",
        description="A identidade pode subir uma instância EC2 anexando um Instance Profile privilegiado e executar comandos via UserData para obter credenciais IMDS.",
        impact="Acesso às credenciais temporárias da role anexada à instância EC2.",
        remediation="Restringir iam:PassRole apenas a roles EC2 de baixo privilégio com Condition iam:PassedToService=ec2.amazonaws.com e exigir IMDSv2.",
    ),
    EscalationRule(
        rule_id="CG-IAM-017",
        title="PassRole + CloudFormation CreateStack (IaC Service Role Escalation)",
        severity="CRITICAL",
        cvss=9.3,
        required_actions=("iam:PassRole", "cloudformation:CreateStack"),
        passed_to_service="cloudformation.amazonaws.com",
        description="A identidade pode passar uma service role privilegiada ao CloudFormation para provisionar recursos administrativos (como novas roles/usuários).",
        impact="Execução indireta de ações administrativas com os privilégios da role do CloudFormation.",
        remediation="Limitar iam:PassRole à service role dedicada do stack e aplicar PermissionsBoundary nas roles criadas.",
    ),
    EscalationRule(
        rule_id="CG-IAM-018",
        title="PassRole + Glue DevEndpoint / Job (Data Plane Privilege Escalation)",
        severity="HIGH",
        cvss=8.8,
        required_actions=("iam:PassRole", "glue:CreateDevEndpoint"),
        passed_to_service="glue.amazonaws.com",
        description="A identidade pode criar um Glue DevEndpoint associado a uma role privilegiada e acessar credenciais via SSH.",
        impact="Elevação de privilégios para a role passada ao serviço AWS Glue.",
        remediation="Restringir iam:PassRole a roles Glue sem permissões IAM e bloquear criação de DevEndpoints fora de ambientes aprovados.",
    ),
)
