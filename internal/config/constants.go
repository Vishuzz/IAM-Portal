// Package config holds validated application configuration and the
// application-wide constants that used to live in src/config/constants.js.
package config

import "time"

// ── Token Lifetimes ────────────────────────────────
const (
	AccessTokenExpiry                 = 15 * time.Minute
	RefreshTokenExpiryDays            = 7
	PasswordResetTokenExpiryHours     = 1
	EmailVerificationTokenExpiryHours = 24
)

// Sentinel token-family UUIDs. The refresh_tokens table doubles as storage for
// single-use password-reset and email-verification tokens; these reserved
// family IDs keep them separated from real refresh-token families.
const (
	PasswordResetFamilyID     = "00000000-0000-0000-0000-000000000000"
	EmailVerificationFamilyID = "11111111-1111-1111-1111-111111111111"
)

// RateLimitRule is a single fixed-window rate limit.
type RateLimitRule struct {
	Window time.Duration
	Max    int
}

// ── Rate Limiting (per-route overrides) ────────────
var RateLimits = struct {
	Auth             RateLimitRule
	PasswordReset    RateLimitRule
	APIAuthenticated RateLimitRule
	APIAdmin         RateLimitRule
}{
	Auth:             RateLimitRule{Window: 15 * time.Minute, Max: 5},
	PasswordReset:    RateLimitRule{Window: time.Hour, Max: 3},
	APIAuthenticated: RateLimitRule{Window: time.Minute, Max: 100},
	APIAdmin:         RateLimitRule{Window: time.Minute, Max: 200},
}

// ── Account Security ───────────────────────────────
const (
	MaxFailedLoginAttempts     = 5
	AccountLockDurationMinutes = 30
	PasswordMinLength          = 8
)

// ── RBAC Default Roles ─────────────────────────────
const (
	RoleSuperAdmin = "super_admin"
	RoleAdmin      = "admin"
	RoleUser       = "user"
)

// ── Audit Actions ──────────────────────────────────
const (
	AuditUserRegistered             = "USER_REGISTERED"
	AuditUserLogin                  = "USER_LOGIN"
	AuditUserLoginFailed            = "USER_LOGIN_FAILED"
	AuditUserLogout                 = "USER_LOGOUT"
	AuditUserUpdated                = "USER_UPDATED"
	AuditUserDeleted                = "USER_DELETED"
	AuditUserLocked                 = "USER_LOCKED"
	AuditUserUnlocked               = "USER_UNLOCKED"
	AuditPasswordChanged            = "PASSWORD_CHANGED"
	AuditPasswordResetRequested     = "PASSWORD_RESET_REQUESTED"
	AuditPasswordResetCompleted     = "PASSWORD_RESET_COMPLETED"
	AuditEmailVerificationRequested = "EMAIL_VERIFICATION_REQUESTED"
	AuditEmailVerified              = "EMAIL_VERIFIED"
	AuditMFAEnabled                 = "MFA_ENABLED"
	AuditMFADisabled                = "MFA_DISABLED"
	AuditMFAVerified                = "MFA_VERIFIED"
	AuditRoleCreated                = "ROLE_CREATED"
	AuditRoleUpdated                = "ROLE_UPDATED"
	AuditRoleDeleted                = "ROLE_DELETED"
	AuditRoleAssigned               = "ROLE_ASSIGNED"
	AuditRoleRemoved                = "ROLE_REMOVED"
	AuditPermissionAssigned         = "PERMISSION_ASSIGNED"
	AuditPermissionRemoved          = "PERMISSION_REMOVED"
	AuditTokenRevoked               = "TOKEN_REVOKED"
	AuditTokenRefreshed             = "TOKEN_REFRESHED"
)

// ── Redis Key Prefixes ─────────────────────────────
const (
	RedisPrefixTokenBlacklist = "bl:"
	RedisPrefixRateLimit      = "rl:"
	RedisPrefixSession        = "sess:"
)

// ── Pagination Defaults ────────────────────────────
const (
	PaginationDefaultPage  = 1
	PaginationDefaultLimit = 20
	PaginationMaxLimit     = 100
)
