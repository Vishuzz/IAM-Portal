package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"

	"github.com/Swatantra-66/aegis/internal/config"
	"github.com/Swatantra-66/aegis/internal/crypto"
	"github.com/Swatantra-66/aegis/internal/httpx"
	"github.com/Swatantra-66/aegis/internal/middleware"
	"github.com/Swatantra-66/aegis/internal/modules/audit"
	"github.com/Swatantra-66/aegis/internal/redisx"
)

type Service struct {
	pool  *pgxpool.Pool
	redis *redisx.Client
	audit *audit.Service
	cfg   *config.Config
}

func NewService(pool *pgxpool.Pool, redis *redisx.Client, audit *audit.Service, cfg *config.Config) *Service {
	return &Service{
		pool:  pool,
		redis: redis,
		audit: audit,
		cfg:   cfg,
	}
}

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

type RegisterInput struct {
	Email     string  `json:"email"`
	Password  string  `json:"password"`
	FirstName *string `json:"first_name"`
	LastName  *string `json:"last_name"`
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var input RegisterInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Email == "" || len(input.Password) < config.PasswordMinLength {
		httpx.BadRequest(w, "Invalid email or password (min 8 characters required)", nil)
		return
	}

	hashedPassword, err := crypto.HashPassword(input.Password)
	if err != nil {
		httpx.InternalServerError(w, "Failed to hash password")
		return
	}

	tx, err := h.service.pool.Begin(r.Context())
	if err != nil {
		httpx.InternalServerError(w, "Transaction start failed")
		return
	}
	defer tx.Rollback(r.Context())

	var userID uuid.UUID
	err = tx.QueryRow(r.Context(), `
		INSERT INTO users (email, password_hash, first_name, last_name)
		VALUES ($1, $2, $3, $4)
		RETURNING id
	`, input.Email, hashedPassword, input.FirstName, input.LastName).Scan(&userID)

	if err != nil {
		httpx.Conflict(w, "An account with this email address already exists")
		return
	}

	// Assign default role 'user'
	var userRoleID uuid.UUID
	err = tx.QueryRow(r.Context(), `SELECT id FROM roles WHERE name = $1`, config.RoleUser).Scan(&userRoleID)
	if err == nil {
		_, _ = tx.Exec(r.Context(), `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)`, userID, userRoleID)
	}

	if err := tx.Commit(r.Context()); err != nil {
		httpx.InternalServerError(w, "Transaction commit failed")
		return
	}

	ip := r.RemoteAddr
	ua := r.UserAgent()
	resID := userID.String()
	_, _ = h.service.audit.Log(r.Context(), &userID, &input.Email, config.AuditUserRegistered, nil, &resID, nil, nil, &ip, &ua)

	httpx.Created(w, "User registered successfully", map[string]interface{}{
		"id":    userID,
		"email": input.Email,
	})
}

type LoginInput struct {
	Email   string `json:"email"`
	Password string `json:"password"`
	MFACode  string `json:"mfa_code"`
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var input LoginInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Email == "" || input.Password == "" {
		httpx.BadRequest(w, "Email and password are required", nil)
		return
	}

	var user struct {
		ID                 uuid.UUID
		Email              string
		PasswordHash       string
		IsActive           bool
		MFAEnabled         bool
		MFASecret          *string
		FailedLoginAttempts int
		LockedUntil        *time.Time
	}

	err := h.service.pool.QueryRow(r.Context(), `
		SELECT id, email, password_hash, is_active, mfa_enabled, mfa_secret, failed_login_attempts, locked_until
		FROM users
		WHERE email = $1
	`, input.Email).Scan(
		&user.ID, &user.Email, &user.PasswordHash, &user.IsActive, &user.MFAEnabled,
		&user.MFASecret, &user.FailedLoginAttempts, &user.LockedUntil,
	)

	ip := r.RemoteAddr
	ua := r.UserAgent()

	if err != nil {
		httpx.Unauthorized(w, "Invalid credentials")
		return
	}

	if !user.IsActive {
		httpx.Forbidden(w, "Account has been deactivated")
		return
	}

	// Check Lock Status
	if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
		httpx.Forbidden(w, "Account is temporarily locked due to multiple failed login attempts")
		return
	}

	// Verify Password
	valid, err := crypto.VerifyPassword(user.PasswordHash, input.Password)
	if err != nil || !valid {
		newAttempts := user.FailedLoginAttempts + 1
		var lockTime *time.Time
		if newAttempts >= config.MaxFailedLoginAttempts {
			t := time.Now().Add(config.AccountLockDurationMinutes * time.Minute)
			lockTime = &t
			resID := user.ID.String()
			_, _ = h.service.audit.Log(r.Context(), &user.ID, &user.Email, config.AuditUserLocked, nil, &resID, nil, nil, &ip, &ua)
		}

		_, _ = h.service.pool.Exec(r.Context(), `
			UPDATE users SET failed_login_attempts = $1, locked_until = $2 WHERE id = $3
		`, newAttempts, lockTime, user.ID)

		resID := user.ID.String()
		_, _ = h.service.audit.Log(r.Context(), &user.ID, &user.Email, config.AuditUserLoginFailed, nil, &resID, nil, nil, &ip, &ua)

		httpx.Unauthorized(w, "Invalid credentials")
		return
	}

	// MFA Check
	if user.MFAEnabled {
		if input.MFACode == "" {
			httpx.OK(w, "MFA code required", map[string]interface{}{
				"mfa_required": true,
				"user_id":      user.ID,
			})
			return
		}

		if user.MFASecret == nil {
			httpx.InternalServerError(w, "MFA configuration error")
			return
		}

		plainSecret, decryptErr := crypto.Decrypt(*user.MFASecret, h.service.cfg.MFA.EncryptionKey)
		if decryptErr != nil || !totp.Validate(input.MFACode, plainSecret) {
			httpx.Unauthorized(w, "Invalid MFA verification code")
			return
		}
	}

	// Reset failed attempts & set last_login_at
	_, _ = h.service.pool.Exec(r.Context(), `
		UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = NOW() WHERE id = $1
	`, user.ID)

	// Generate Access and Refresh Tokens
	tokenPair, err := h.service.generateTokenPair(r.Context(), user.ID, user.Email)
	if err != nil {
		httpx.InternalServerError(w, "Failed to generate authentication tokens")
		return
	}

	resID := user.ID.String()
	_, _ = h.service.audit.Log(r.Context(), &user.ID, &user.Email, config.AuditUserLogin, nil, &resID, nil, nil, &ip, &ua)

	httpx.OK(w, "Login successful", tokenPair)
}

type RefreshInput struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var input RefreshInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.RefreshToken == "" {
		httpx.BadRequest(w, "refresh_token is required", nil)
		return
	}

	tokenHash := crypto.HashToken(input.RefreshToken)

	var tokenRecord struct {
		ID        uuid.UUID
		UserID    uuid.UUID
		FamilyID  uuid.UUID
		ExpiresAt time.Time
		Revoked   bool
	}

	err := h.service.pool.QueryRow(r.Context(), `
		SELECT id, user_id, family_id, expires_at, revoked
		FROM refresh_tokens
		WHERE token_hash = $1
	`, tokenHash).Scan(
		&tokenRecord.ID, &tokenRecord.UserID, &tokenRecord.FamilyID,
		&tokenRecord.ExpiresAt, &tokenRecord.Revoked,
	)

	ip := r.RemoteAddr
	ua := r.UserAgent()

	// Reuse Breach Detection!
	if err == nil && tokenRecord.Revoked {
		// Revoke ENTIRE family in DB
		_, _ = h.service.pool.Exec(r.Context(), `
			UPDATE refresh_tokens SET revoked = true WHERE family_id = $1
		`, tokenRecord.FamilyID)

		resID := tokenRecord.UserID.String()
		_, _ = h.service.audit.Log(r.Context(), &tokenRecord.UserID, nil, config.AuditTokenRevoked, nil, &resID, nil, map[string]string{
			"reason":    "TOKEN_REUSE_BREACH_DETECTED",
			"family_id": tokenRecord.FamilyID.String(),
		}, &ip, &ua)

		httpx.Unauthorized(w, "Revoked token reuse detected. Token family invalidated for security.")
		return
	}

	if err != nil || tokenRecord.ExpiresAt.Before(time.Now()) {
		httpx.Unauthorized(w, "Invalid or expired refresh token")
		return
	}

	// Revoke old token
	_, _ = h.service.pool.Exec(r.Context(), `UPDATE refresh_tokens SET revoked = true WHERE id = $1`, tokenRecord.ID)

	// Fetch user details to generate new tokens
	var email string
	err = h.service.pool.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1 AND is_active = true`, tokenRecord.UserID).Scan(&email)
	if err != nil {
		httpx.Unauthorized(w, "User account inactive or not found")
		return
	}

	// Generate new refresh token under SAME family_id
	newRawRefreshToken, _ := crypto.GenerateRandomToken(32)
	newTokenHash := crypto.HashToken(newRawRefreshToken)
	newExpiresAt := time.Now().AddDate(0, 0, config.RefreshTokenExpiryDays)

	_, err = h.service.pool.Exec(r.Context(), `
		INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
		VALUES ($1, $2, $3, $4)
	`, tokenRecord.UserID, newTokenHash, tokenRecord.FamilyID, newExpiresAt)

	if err != nil {
		httpx.InternalServerError(w, "Failed to store refreshed token")
		return
	}

	// Issue new Access Token
	accessToken, err := h.service.generateAccessToken(r.Context(), tokenRecord.UserID, email, tokenRecord.FamilyID.String())
	if err != nil {
		httpx.InternalServerError(w, "Failed to issue new access token")
		return
	}

	resID := tokenRecord.UserID.String()
	_, _ = h.service.audit.Log(r.Context(), &tokenRecord.UserID, &email, config.AuditTokenRefreshed, nil, &resID, nil, nil, &ip, &ua)

	httpx.OK(w, "Token refreshed successfully", map[string]interface{}{
		"access_token":  accessToken,
		"refresh_token": newRawRefreshToken,
		"expires_in":    int(config.AccessTokenExpiry.Seconds()),
	})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetUserClaims(r.Context())
	if !ok {
		httpx.Unauthorized(w, "User authentication context missing")
		return
	}

	// Blacklist Access Token in Redis
	if claims.JTI != "" && claims.ExpiresAt != nil {
		ttl := time.Until(claims.ExpiresAt.Time)
		if ttl > 0 {
			_ = h.service.redis.BlacklistToken(r.Context(), claims.JTI, ttl)
		}
	}

	var input RefreshInput
	_ = json.NewDecoder(r.Body).Decode(&input)
	if input.RefreshToken != "" {
		tokenHash := crypto.HashToken(input.RefreshToken)
		_, _ = h.service.pool.Exec(r.Context(), `UPDATE refresh_tokens SET revoked = true WHERE token_hash = $1`, tokenHash)
	}

	userID, _ := uuid.Parse(claims.UserID)
	ip := r.RemoteAddr
	ua := r.UserAgent()
	email := claims.Email
	resID := claims.UserID
	_, _ = h.service.audit.Log(r.Context(), &userID, &email, config.AuditUserLogout, nil, &resID, nil, nil, &ip, &ua)

	httpx.OK(w, "Logged out successfully", nil)
}

func (s *Service) generateTokenPair(ctx context.Context, userID uuid.UUID, email string) (map[string]interface{}, error) {
	familyID := uuid.New()
	rawRefreshToken, err := crypto.GenerateRandomToken(32)
	if err != nil {
		return nil, err
	}

	tokenHash := crypto.HashToken(rawRefreshToken)
	expiresAt := time.Now().AddDate(0, 0, config.RefreshTokenExpiryDays)

	_, err = s.pool.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
		VALUES ($1, $2, $3, $4)
	`, userID, tokenHash, familyID, expiresAt)

	if err != nil {
		return nil, err
	}

	accessToken, err := s.generateAccessToken(ctx, userID, email, familyID.String())
	if err != nil {
		return nil, err
	}

	var user struct {
		ID              uuid.UUID `json:"id"`
		Email           string    `json:"email"`
		FirstName       *string   `json:"first_name"`
		LastName        *string   `json:"last_name"`
		IsActive        bool      `json:"is_active"`
		IsEmailVerified bool      `json:"is_email_verified"`
		MFAEnabled      bool      `json:"mfa_enabled"`
		Roles           []string  `json:"roles"`
		Permissions     []string  `json:"permissions"`
	}

	user.ID = userID
	user.Email = email

	rows, _ := s.pool.Query(ctx, `
		SELECT r.name, COALESCE(p.name, '')
		FROM user_roles ur
		JOIN roles r ON ur.role_id = r.id
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		WHERE ur.user_id = $1
	`, userID)
	if rows != nil {
		defer rows.Close()
		roleMap := make(map[string]bool)
		permMap := make(map[string]bool)
		for rows.Next() {
			var rName, pName string
			if err := rows.Scan(&rName, &pName); err == nil {
				if rName != "" {
					roleMap[rName] = true
				}
				if pName != "" {
					permMap[pName] = true
				}
			}
		}
		user.Roles = make([]string, 0, len(roleMap))
		for r := range roleMap {
			user.Roles = append(user.Roles, r)
		}
		user.Permissions = make([]string, 0, len(permMap))
		for p := range permMap {
			user.Permissions = append(user.Permissions, p)
		}
	}

	_ = s.pool.QueryRow(ctx, `
		SELECT first_name, last_name, is_active, is_email_verified, mfa_enabled
		FROM users WHERE id = $1
	`, userID).Scan(&user.FirstName, &user.LastName, &user.IsActive, &user.IsEmailVerified, &user.MFAEnabled)

	return map[string]interface{}{
		"user":          user,
		"access_token":  accessToken,
		"refresh_token": rawRefreshToken,
		"token_type":    "Bearer",
		"expires_in":    int(config.AccessTokenExpiry.Seconds()),
	}, nil
}

func (s *Service) generateAccessToken(ctx context.Context, userID uuid.UUID, email, familyID string) (string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.name, COALESCE(p.name, '')
		FROM user_roles ur
		JOIN roles r ON ur.role_id = r.id
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		WHERE ur.user_id = $1
	`, userID)

	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	defer rows.Close()

	roleSet := make(map[string]bool)
	permSet := make(map[string]bool)

	for rows.Next() {
		var roleName, permName string
		if err := rows.Scan(&roleName, &permName); err == nil {
			if roleName != "" {
				roleSet[roleName] = true
			}
			if permName != "" {
				permSet[permName] = true
			}
		}
	}

	roles := make([]string, 0, len(roleSet))
	for r := range roleSet {
		roles = append(roles, r)
	}

	permissions := make([]string, 0, len(permSet))
	for p := range permSet {
		permissions = append(permissions, p)
	}

	jti := uuid.New().String()
	now := time.Now()

	claims := middleware.UserClaims{
		UserID:      userID.String(),
		Email:       email,
		Roles:       roles,
		Permissions: permissions,
		JTI:         jti,
		FamilyID:    familyID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.cfg.App.Name,
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(config.AccessTokenExpiry)),
			ID:        jti,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(s.cfg.JWT.Secret))
}
