package mfa

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"

	"github.com/Swatantra-66/aegis/internal/config"
	"github.com/Swatantra-66/aegis/internal/crypto"
	"github.com/Swatantra-66/aegis/internal/httpx"
	"github.com/Swatantra-66/aegis/internal/middleware"
	"github.com/Swatantra-66/aegis/internal/modules/audit"
)

type Service struct {
	pool   *pgxpool.Pool
	audit  *audit.Service
	mfaCfg config.MFAConfig
}

func NewService(pool *pgxpool.Pool, audit *audit.Service, mfaCfg config.MFAConfig) *Service {
	return &Service{pool: pool, audit: audit, mfaCfg: mfaCfg}
}

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) Setup(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetUserClaims(r.Context())
	if !ok {
		httpx.Unauthorized(w, "User claims missing")
		return
	}

	userID, err := uuid.Parse(claims.UserID)
	if err != nil {
		httpx.Unauthorized(w, "Invalid user ID")
		return
	}

	var mfaEnabled bool
	err = h.service.pool.QueryRow(r.Context(), `SELECT mfa_enabled FROM users WHERE id = $1`, userID).Scan(&mfaEnabled)
	if err != nil {
		httpx.NotFound(w, "User not found")
		return
	}
	if mfaEnabled {
		httpx.BadRequest(w, "MFA is already enabled on this account", nil)
		return
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Aegis-IAM",
		AccountName: claims.Email,
	})
	if err != nil {
		httpx.InternalServerError(w, "Failed to generate MFA secret key")
		return
	}

	encryptedSecret, err := crypto.Encrypt(key.Secret(), h.service.mfaCfg.EncryptionKey)
	if err != nil {
		httpx.InternalServerError(w, "Failed to encrypt MFA secret")
		return
	}

	_, err = h.service.pool.Exec(r.Context(), `UPDATE users SET mfa_secret = $1 WHERE id = $2`, encryptedSecret, userID)
	if err != nil {
		httpx.InternalServerError(w, "Failed to store MFA secret")
		return
	}

	httpx.OK(w, "MFA setup initiated. Scan QR code and verify to activate.", map[string]interface{}{
		"secret":      key.Secret(),
		"qr_code_uri": key.URL(),
	})
}

type VerifyInput struct {
	Code string `json:"code"`
}

func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetUserClaims(r.Context())
	if !ok {
		httpx.Unauthorized(w, "User claims missing")
		return
	}

	userID, err := uuid.Parse(claims.UserID)
	if err != nil {
		httpx.Unauthorized(w, "Invalid user ID")
		return
	}

	var input VerifyInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Code == "" {
		httpx.BadRequest(w, "MFA verification code is required", nil)
		return
	}

	var encryptedSecret *string
	err = h.service.pool.QueryRow(r.Context(), `SELECT mfa_secret FROM users WHERE id = $1`, userID).Scan(&encryptedSecret)
	if err != nil || encryptedSecret == nil {
		httpx.BadRequest(w, "MFA setup has not been initiated", nil)
		return
	}

	plainSecret, err := crypto.Decrypt(*encryptedSecret, h.service.mfaCfg.EncryptionKey)
	if err != nil {
		httpx.InternalServerError(w, "Failed to decrypt MFA secret")
		return
	}

	valid := totp.Validate(input.Code, plainSecret)
	if !valid {
		httpx.BadRequest(w, "Invalid MFA code", nil)
		return
	}

	// Generate backup codes
	backupCodes := make([]string, 8)
	for i := 0; i < 8; i++ {
		code, _ := crypto.GenerateRandomToken(4)
		backupCodes[i] = strings.ToUpper(code)
	}
	backupCodesJSON, _ := json.Marshal(backupCodes)

	_, err = h.service.pool.Exec(r.Context(), `
		UPDATE users SET mfa_enabled = true, mfa_backup_codes = $1, updated_at = NOW() WHERE id = $2
	`, string(backupCodesJSON), userID)

	if err != nil {
		httpx.InternalServerError(w, "Failed to activate MFA")
		return
	}

	ip := r.RemoteAddr
	ua := r.UserAgent()
	actorEmail := claims.Email
	resID := userID.String()
	_, _ = h.service.audit.Log(r.Context(), &userID, &actorEmail, config.AuditMFAEnabled, nil, &resID, nil, nil, &ip, &ua)

	httpx.OK(w, "MFA successfully verified and activated", map[string]interface{}{
		"backup_codes": backupCodes,
	})
}

type ValidateInput struct {
	UserID string `json:"user_id"`
	Code   string `json:"code"`
}

func (h *Handler) Validate(w http.ResponseWriter, r *http.Request) {
	var input ValidateInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.UserID == "" || input.Code == "" {
		httpx.BadRequest(w, "user_id and code are required", nil)
		return
	}

	userID, err := uuid.Parse(input.UserID)
	if err != nil {
		httpx.BadRequest(w, "Invalid user_id format", nil)
		return
	}

	var mfaEnabled bool
	var encryptedSecret *string
	err = h.service.pool.QueryRow(r.Context(), `SELECT mfa_enabled, mfa_secret FROM users WHERE id = $1`, userID).Scan(&mfaEnabled, &encryptedSecret)
	if err != nil || !mfaEnabled || encryptedSecret == nil {
		httpx.BadRequest(w, "MFA is not enabled for this user", nil)
		return
	}

	plainSecret, err := crypto.Decrypt(*encryptedSecret, h.service.mfaCfg.EncryptionKey)
	if err != nil {
		httpx.InternalServerError(w, "Failed to decrypt MFA secret")
		return
	}

	if !totp.Validate(input.Code, plainSecret) {
		httpx.Unauthorized(w, "Invalid TOTP security code")
		return
	}

	httpx.OK(w, "MFA validation successful", nil)
}

func (h *Handler) Disable(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetUserClaims(r.Context())
	if !ok {
		httpx.Unauthorized(w, "User claims missing")
		return
	}

	userID, err := uuid.Parse(claims.UserID)
	if err != nil {
		httpx.Unauthorized(w, "Invalid user ID")
		return
	}

	var input VerifyInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Code == "" {
		httpx.BadRequest(w, "Current MFA code is required to disable MFA", nil)
		return
	}

	var encryptedSecret *string
	err = h.service.pool.QueryRow(r.Context(), `SELECT mfa_secret FROM users WHERE id = $1 AND mfa_enabled = true`, userID).Scan(&encryptedSecret)
	if err != nil || encryptedSecret == nil {
		httpx.BadRequest(w, "MFA is not enabled for this account", nil)
		return
	}

	plainSecret, err := crypto.Decrypt(*encryptedSecret, h.service.mfaCfg.EncryptionKey)
	if err != nil {
		httpx.InternalServerError(w, "Failed to decrypt MFA secret")
		return
	}

	if !totp.Validate(input.Code, plainSecret) {
		httpx.Unauthorized(w, "Invalid MFA code")
		return
	}

	_, err = h.service.pool.Exec(r.Context(), `UPDATE users SET mfa_enabled = false, mfa_secret = NULL, mfa_backup_codes = NULL, updated_at = NOW() WHERE id = $1`, userID)
	if err != nil {
		httpx.InternalServerError(w, "Failed to disable MFA")
		return
	}

	httpx.OK(w, "MFA disabled successfully", nil)
}
