# Phase 7: Cloud, Containers & IaC

Load this reference **only** when cloud, container, Kubernetes, or IaC files are present.

## 1. IAM & Access Control
- **Problem patterns:**
  - Terraform: `actions = ["*"]`, `resources = ["*"]`, or `AdministratorAccess` attached to app roles.
  - Long-lived static IAM access keys instead of OIDC / IAM roles.
- **What good looks like:** Least-privilege scoped policies, short-lived credentials (OIDC/STS), MFA enforced on root/admin accounts.
- **Mappings:** CWE-269, NIST CSF `PR.AA`, ISO 27001 `A.8.2`.

## 2. Storage & Encryption
- **Problem patterns:**
  - Terraform S3: `acl = "public-read"`, `block_public_acls = false`, missing `server_side_encryption_configuration`, missing `versioning`.
- **What good looks like:** Public access blocked at account/bucket level, KMS/AES-256 encryption at rest, versioning enabled.

## 3. Network Security
- **Problem patterns:**
  - Security Group / firewall: `cidr_blocks = ["0.0.0.0/0"]` on ports `22` (SSH), `3389` (RDP), `5432` (Postgres), `3306` (MySQL), `6379` (Redis).
- **What good looks like:** Private subnets for databases/internal services, bastion/SSM Session Manager instead of public SSH, TLS everywhere.

## 4. Containers & Kubernetes
- **Problem patterns:**
  - `Dockerfile`: missing `USER` directive (runs as `root`), `FROM node:latest` (unpinned tag), secrets in `ENV` or `ARG`.
  - `docker-compose.yml` / k8s: `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork: true`, `runAsUser: 0`, missing `NetworkPolicy`.
- **What good looks like:** Non-root `USER`, pinned image digests/tags, multi-stage builds, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, k8s RBAC + NetworkPolicies.

## 5. Shared-Responsibility Breakdown
Document what the **Cloud Provider** secures (physical hosts, hypervisor, managed control plane) vs. what the **Customer** secures (IAM, data encryption, OS/container patching, network rules, application code) for each service used (e.g., IaaS EC2 vs. PaaS App Engine/Vercel vs. SaaS).
