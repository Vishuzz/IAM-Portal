# Aegis IAM — Quick Start Guide

Welcome to the **Aegis IAM** Quick Start Guide! This document walks you through spinning up the complete Aegis ecosystem (PostgreSQL, Redis, Go Backend, and React Frontend) in under **3 minutes**.

---

## Prerequisites

Ensure you have the following installed on your machine:
- **Golang**: `v1.26.0` or higher (`go version`)
- **Node.js**: `v18.0.0` or higher (`node -v`)
- **Docker & Docker Compose**: For instant database & Redis services (`docker compose version`)
  - *(Alternatively, local PostgreSQL 14+ and Redis 6+ instances)*
- **Git**

---

## 3-Minute Fast Track

### 1. Clone Repository & Setup Environment

```bash
# Clone the repository
git clone https://github.com/Swatantra-66/aegis.git
cd aegis

# Copy environment template
cp .env.example .env
```

---

### 2. Start Infrastructure (PostgreSQL & Redis)

Start PostgreSQL (`:5432`) and Redis (`:6379`) via Docker Compose:

```bash
docker compose up -d
```

Check container health:
```bash
docker compose ps
```

---

### 3. Build & Launch Go Backend API (`http://localhost:3000`)

The Go backend server automatically executes database migrations and seeds default RBAC roles on startup:

```bash
# Build the Go server binary
go build -o aegis-server ./cmd/server

# Run the backend server
./aegis-server
```

---

### 4. Launch React Frontend (`http://localhost:5173`)

In a new terminal window:

```bash
cd frontend
npm install
npm run dev
```

---

## 🌐 Access Points & Useful URLs

| Service | URL | Description |
| :--- | :--- | :--- |
| **Frontend Portal** | [http://localhost:5173](http://localhost:5173) | Interactive React UI with Login, Register, MFA Setup, and Admin Dashboard |
| **Backend API** | [http://localhost:3000](http://localhost:3000) | Go REST API server |
| **Health Check** | [http://localhost:3000/health](http://localhost:3000/health) | Live DB & Redis connectivity status |

---

## 👤 Creating Your First Admin Account

1. **Register a new account via Frontend or API:**
   Navigate to `http://localhost:5173/register` or execute:
   ```bash
   curl -X POST http://localhost:3000/api/v1/auth/register \
     -H "Content-Type: application/json" \
     -d '{
       "email": "admin@example.com",
       "password": "Password123!",
       "first_name": "System",
       "last_name": "Admin"
     }'
   ```

2. **Promote to Super Admin:**
   Run a SQL query in PostgreSQL to assign the `super_admin` role:
   ```bash
   psql -U postgres -d iam_portal -c "INSERT INTO user_roles (user_id, role_id) SELECT u.id, r.id FROM users u, roles r WHERE u.email = 'admin@example.com' AND r.name = 'super_admin' ON CONFLICT DO NOTHING;"
   ```

3. **Log in** at `http://localhost:5173/login` with your credentials to access the full Administrative Console.

---

## Testing

Run the full Go automated test suite across all packages:

```bash
go test -v ./...
```
