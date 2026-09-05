<div align="center">

  <img src="./docs/assets/aegis-logo-new.png" alt="Aegis IAM Logo" width="100" height="100" />

  <h1>AEGIS IAM</h1>

  <p><strong>Enterprise Identity & Access Management Infrastructure</strong></p>
  <p><em>Production-grade, zero-trust IAM portal written in High-Performance Golang featuring JWT/OAuth 2.0, granular RBAC, RFC 6238 TOTP MFA, distributed Redis rate limiting, and tamper-evident PostgreSQL audit logging.</em></p>

  <p>
    <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8.svg?style=for-the-badge&logo=go&logoColor=white" alt="Go" /></a>
    <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge" alt="License" /></a>
    <a href="https://github.com/Swatantra-66/aegis"><img src="https://img.shields.io/badge/Security-Argon2id%20%2B%20AES--256-7952CC.svg?style=for-the-badge" alt="Security" /></a>
    <a href="https://redis.io/"><img src="https://img.shields.io/badge/Cache-Redis%206%2B-DC382D.svg?style=for-the-badge&logo=redis&logoColor=white" alt="Redis" /></a>
    <a href="https://www.postgresql.org/"><img src="https://img.shields.io/badge/Database-PostgreSQL%2014%2B-4169E1.svg?style=for-the-badge&logo=postgresql&logoColor=white" alt="Postgres" /></a>
    <a href="https://www.docker.com/"><img src="https://img.shields.io/badge/Docker-Ready-2496ED.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" /></a>
  </p>

  <p>
    <a href="#high-level-design"><b>High-Level Design</b></a> •
    <a href="./SRS.md"><b>SRS Document</b></a> •
    <a href="#-features"><b>Features</b></a> •
    <a href="./ARCHITECTURE.md"><b>Detailed Design</b></a> •
    <a href="./SECURITY.md"><b>Security Policy</b></a> •
    <a href="./ROADMAP.md"><b>Roadmap</b></a> •
    <a href="./QUICKSTART.md"><b>Quick Start</b></a> •
    <a href="./CONTRIBUTING.md"><b>Contributing</b></a>
  </p>

</div>

---

## High-Level Design

```mermaid
graph TD
    Client["Client / React Frontend\n(Vite SPA)"] -->|HTTPS / REST API| Gateway["API Gateway / Go Chi Server\n(Security Headers, Rate-Limiter, CORS)"]
    
    subgraph "Aegis Core Backend (Golang)"
        Gateway --> AuthMW["Auth & RBAC Middleware"]
        AuthMW --> AuthMod["Auth Module\n(Argon2, JWT, Tokens)"]
        AuthMW --> MfaMod["MFA Module\n(TOTP, AES-256)"]
        AuthMW --> RolesMod["Roles & RBAC Module"]
        AuthMW --> AuditMod["Audit Logging Module\n(SHA-256 Hash Chain)"]
    end

    subgraph "Data & Cache Layer"
        AuthMod -->|Session / Blacklist / Rate-Limit| Redis[("Redis 6+ (In-Memory)")]
        AuthMod -->|Users, Roles, Permissions| Postgres[("PostgreSQL 14+ (Persistent Store)")]
        AuditMod -->|Tamper-Evident Logs| Postgres
    end
```

### System Design Layer Breakdown

| Layer | Component | Technical Implementation & Responsibility |
| :--- | :--- | :--- |
| **1. Client Tier** | Vite React SPA & External APIs | Reactive user interface, multi-step MFA modal, live audit log viewer, and JWT token storage. |
| **2. API Gateway & Security** | Go Chi Router, CORS, Tiered Redis Rate Limiter | Distributed brute-force mitigation (auth: 5 req/15min, api: 100 req/15min), security headers. |
| **3. Middleware Pipeline** | JWT Authenticator, RBAC Guard, Structured Logger | Bearer access token verification, permission bitmask evaluation, and structured JSON telemetry. |
| **4. Domain Modules** | Auth, Token RTR, MFA (TOTP), Roles, Audit | Argon2id hashing, family-based refresh token rotation, AES-256 encrypted TOTP seeds, SHA-256 audit chaining. |
| **5. Storage Tier** | Redis Cluster + PostgreSQL 14+ | In-memory token blacklist (`SETEX bl:<jti>`) + ACID persistent relational schemas. |

---

## Features

### Core Features
- **OAuth 2.0 / JWT Authentication** — Register, login, token refresh with rotation, logout
- **Multi-Factor Authentication (MFA)** — TOTP-based (Google Authenticator compatible) with backup codes
- **Role-Based Access Control (RBAC)** — Roles, permissions, junction tables, middleware guards
- **Token Lifecycle Management** — Short-lived access tokens (15min), refresh token rotation with reuse detection, Redis-backed blacklist (`bl:<jti>`)
- **Tamper-Evident Audit Logging** — SHA-256 checksum chaining, filterable queries, continuous integrity verification (`/api/v1/audit/verify`)
- **API Rate Limiting** — Tiered limits per endpoint type (auth, API, admin)
- **Security Hardened** — Argon2id hashing (`m=65536, t=3, p=4`), security headers, CORS, AES-256-GCM encryption for MFA secrets

---

## Tech Stack

| Component | Technology |
|:---|:---|
| **Language / Runtime** | Golang (Go 1.26+) |
| **Web Router** | Chi v5 (`github.com/go-chi/chi/v5`) |
| **Database Driver** | pgxpool v5 (`github.com/jackc/pgx/v5`) |
| **Cache Driver** | go-redis v9 (`github.com/redis/go-redis/v9`) |
| **Authentication** | JWT (`github.com/golang-jwt/jwt/v5`) |
| **Password Hashing** | Argon2id (`golang.org/x/crypto/argon2`) |
| **MFA** | TOTP (`github.com/pquerna/otp/totp`) |
| **Frontend** | React + Vite SPA (JavaScript) |
| **Styling & Aesthetics** | Aegis Obsidian Cyber Design System (Vanilla CSS) |

---

## Project Structure

```
aegis/
├── cmd/
│   └── server/
│       └── main.go          # Entry point, database connections, graceful shutdown
├── internal/
│   ├── config/              # Environment configuration & constants
│   ├── crypto/              # Argon2id, AES-256-GCM, SHA-256 audit chaining
│   ├── db/                  # Pgxpool connection & embedded schema migrations/seeds
│   ├── httpx/               # Standardized JSON response formatters
│   ├── logger/              # Structured logging
│   ├── middleware/          # Authenticate, Authorize, RateLimiter, RequestLogger
│   ├── modules/
│   │   ├── audit/           # Tamper-evident logging & SHA-256 chain verification
│   │   ├── auth/            # Register, Login, RTR Refresh, Logout
│   │   ├── mfa/             # TOTP setup, verify, validate, disable
│   │   ├── roles/           # Role & permission RBAC management
│   │   └── users/           # User CRUD & profile management
│   ├── redisx/              # Redis client & token blacklist (bl:<jti>)
│   └── server/              # Chi router assembly & middleware wiring
└── frontend/                # React Vite SPA Frontend
```

---

## Quick Start

### Prerequisites
- **Golang** 1.26+
- **Node.js** 18+ (for frontend)
- **PostgreSQL** 14+ & **Redis** 6+ (or via Docker Compose)

### Installation & Setup

```bash
# 1. Clone the repository
git clone https://github.com/Swatantra-66/aegis.git
cd aegis

# 2. Configure environment variables
cp .env.example .env

# 3. Start Infrastructure (PostgreSQL & Redis)
docker compose up -d

# 4. Build and run the Go backend server
go build -o aegis-server ./cmd/server
./aegis-server

# 5. In a separate terminal, launch the frontend
cd frontend
npm install
npm run dev
```

---

## API Endpoints

### Authentication

| Method | Endpoint | Description | Auth |
|:---|:---|:---|:---|
| POST | `/api/v1/auth/register` | Register new user | ✗ |
| POST | `/api/v1/auth/login` | Login (returns JWT + User profile) | ✗ |
| POST | `/api/v1/auth/refresh` | Refresh access token | ✗ |
| POST | `/api/v1/auth/logout` | Revoke tokens | ✓ |

### Users

| Method | Endpoint | Description | Permission |
|:---|:---|:---|:---|
| GET | `/api/v1/users/me` | Get own profile | Any authenticated |
| GET | `/api/v1/users` | List users (paginated) | `user:read` |
| GET | `/api/v1/users/:id` | Get user by ID | `user:read` |
| PATCH | `/api/v1/users/:id` | Update user | `user:update` |
| DELETE | `/api/v1/users/:id` | Deactivate user | `user:delete` |

### RBAC (Roles & Permissions)

| Method | Endpoint | Description | Permission |
|:---|:---|:---|:---|
| GET | `/api/v1/roles` | List all roles | `role:read` |
| POST | `/api/v1/roles` | Create role | `role:create` |
| GET | `/api/v1/roles/:id` | Get role details | `role:read` |
| DELETE | `/api/v1/roles/:id` | Delete role | `role:delete` |
| GET | `/api/v1/roles/permissions` | List all permissions | `role:read` |

### MFA

| Method | Endpoint | Description | Auth |
|:---|:---|:---|:---|
| POST | `/api/v1/mfa/setup` | Generate TOTP secret | ✓ |
| POST | `/api/v1/mfa/verify` | Activate MFA & backup codes | ✓ |
| POST | `/api/v1/mfa/validate` | Validate TOTP code during login | ✗ |
| DELETE | `/api/v1/mfa/disable` | Disable MFA | ✓ |

### Audit & System

| Method | Endpoint | Description | Permission |
|:---|:---|:---|:---|
| GET | `/api/v1/audit` | Query audit logs | `audit:read` |
| GET | `/api/v1/audit/verify` | Verify log SHA-256 chain integrity | `audit:verify` |
| GET | `/health` | Health check (DB + Redis status) | Public |

---

## Testing

Run the full Go test suite across all packages:

```bash
go test -v ./...
```

---

## Security Policy

- **Argon2id** password hashing (`m=65536, t=3, p=4`)
- **JWT** with short-lived access tokens (15min) + refresh token rotation
- **Redis blacklist** for revoked tokens (`SETEX bl:<jti>`)
- **Account lockout** after 5 failed login attempts (30min)
- **TOTP MFA** with AES-256-GCM encrypted secrets at rest
- **Rate limiting** on auth and API endpoints
- **Tamper-evident** audit logs with continuous SHA-256 checksum chaining

---

## License

MIT
