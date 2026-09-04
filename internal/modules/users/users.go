package users

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Swatantra-66/aegis/internal/httpx"
	"github.com/Swatantra-66/aegis/internal/middleware"
	"github.com/Swatantra-66/aegis/internal/modules/audit"
)

type UserProfile struct {
	ID                uuid.UUID `json:"id"`
	Email             string    `json:"email"`
	FirstName         *string   `json:"first_name"`
	LastName          *string   `json:"last_name"`
	IsActive          bool      `json:"is_active"`
	IsEmailVerified   bool      `json:"is_email_verified"`
	MFAEnabled        bool      `json:"mfa_enabled"`
	FailedLoginCount  int       `json:"failed_login_attempts"`
	LockedUntil       *time.Time`json:"locked_until"`
	LastLoginAt       *time.Time`json:"last_login_at"`
	CreatedAt         time.Time `json:"created_at"`
	Roles             []string  `json:"roles"`
	Permissions       []string  `json:"permissions"`
}

type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Service
}

func NewService(pool *pgxpool.Pool, audit *audit.Service) *Service {
	return &Service{pool: pool, audit: audit}
}

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) GetMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.GetUserClaims(r.Context())
	if !ok {
		httpx.Unauthorized(w, "User authentication context missing")
		return
	}

	userID, err := uuid.Parse(claims.UserID)
	if err != nil {
		httpx.Unauthorized(w, "Invalid user ID in claims")
		return
	}

	var user UserProfile
	var rolesJSON, permsJSON []byte

	err = h.service.pool.QueryRow(r.Context(), `
		SELECT u.id, u.email, u.first_name, u.last_name, u.is_active, u.is_email_verified, u.mfa_enabled,
		       u.failed_login_attempts, u.locked_until, u.last_login_at, u.created_at,
		       COALESCE(json_agg(DISTINCT r.name) FILTER (WHERE r.name IS NOT NULL), '[]') AS roles,
		       COALESCE(json_agg(DISTINCT p.name) FILTER (WHERE p.name IS NOT NULL), '[]') AS permissions
		FROM users u
		LEFT JOIN user_roles ur ON u.id = ur.user_id
		LEFT JOIN roles r ON ur.role_id = r.id
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		WHERE u.id = $1
		GROUP BY u.id
	`, userID).Scan(
		&user.ID, &user.Email, &user.FirstName, &user.LastName, &user.IsActive, &user.IsEmailVerified,
		&user.MFAEnabled, &user.FailedLoginCount, &user.LockedUntil, &user.LastLoginAt, &user.CreatedAt,
		&rolesJSON, &permsJSON,
	)

	if err != nil {
		httpx.NotFound(w, "User profile not found")
		return
	}

	_ = json.Unmarshal(rolesJSON, &user.Roles)
	_ = json.Unmarshal(permsJSON, &user.Permissions)

	httpx.OK(w, "Profile retrieved successfully", user)
}

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	page, _ := strconv.Atoi(query.Get("page"))
	if page <= 0 {
		page = 1
	}
	limit, _ := strconv.Atoi(query.Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	offset := (page - 1) * limit
	search := query.Get("search")

	var total int64
	_ = h.service.pool.QueryRow(r.Context(), `
		SELECT COUNT(*) FROM users
		WHERE ($1::text = '' OR email ILIKE '%' || $1 || '%' OR first_name ILIKE '%' || $1 || '%' OR last_name ILIKE '%' || $1 || '%')
	`, search).Scan(&total)

	rows, err := h.service.pool.Query(r.Context(), `
		SELECT u.id, u.email, u.first_name, u.last_name, u.is_active, u.is_email_verified, u.mfa_enabled,
		       u.failed_login_attempts, u.locked_until, u.last_login_at, u.created_at,
		       COALESCE(json_agg(DISTINCT r.name) FILTER (WHERE r.name IS NOT NULL), '[]') AS roles,
		       COALESCE(json_agg(DISTINCT p.name) FILTER (WHERE p.name IS NOT NULL), '[]') AS permissions
		FROM users u
		LEFT JOIN user_roles ur ON u.id = ur.user_id
		LEFT JOIN roles r ON ur.role_id = r.id
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		WHERE ($1::text = '' OR u.email ILIKE '%' || $1 || '%' OR u.first_name ILIKE '%' || $1 || '%' OR u.last_name ILIKE '%' || $1 || '%')
		GROUP BY u.id
		ORDER BY u.created_at DESC
		LIMIT $2 OFFSET $3
	`, search, limit, offset)

	if err != nil {
		httpx.InternalServerError(w, "Failed to query users")
		return
	}
	defer rows.Close()

	userList := make([]UserProfile, 0)
	for rows.Next() {
		var u UserProfile
		var rolesJSON, permsJSON []byte
		err := rows.Scan(
			&u.ID, &u.Email, &u.FirstName, &u.LastName, &u.IsActive, &u.IsEmailVerified,
			&u.MFAEnabled, &u.FailedLoginCount, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt,
			&rolesJSON, &permsJSON,
		)
		if err != nil {
			httpx.InternalServerError(w, "Error scanning user rows")
			return
		}
		_ = json.Unmarshal(rolesJSON, &u.Roles)
		_ = json.Unmarshal(permsJSON, &u.Permissions)
		userList = append(userList, u)
	}

	totalPages := int((total + int64(limit) - 1) / int64(limit))
	meta := httpx.PaginationMeta{
		Page:       page,
		Limit:      limit,
		Total:      total,
		TotalPages: totalPages,
	}

	httpx.OKWithMeta(w, "Users list retrieved successfully", userList, meta)
}

func (h *Handler) GetUserByID(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	targetID, err := uuid.Parse(idStr)
	if err != nil {
		httpx.BadRequest(w, "Invalid user ID format", nil)
		return
	}

	var user UserProfile
	var rolesJSON, permsJSON []byte
	err = h.service.pool.QueryRow(r.Context(), `
		SELECT u.id, u.email, u.first_name, u.last_name, u.is_active, u.is_email_verified, u.mfa_enabled,
		       u.failed_login_attempts, u.locked_until, u.last_login_at, u.created_at,
		       COALESCE(json_agg(DISTINCT r.name) FILTER (WHERE r.name IS NOT NULL), '[]') AS roles,
		       COALESCE(json_agg(DISTINCT p.name) FILTER (WHERE p.name IS NOT NULL), '[]') AS permissions
		FROM users u
		LEFT JOIN user_roles ur ON u.id = ur.user_id
		LEFT JOIN roles r ON ur.role_id = r.id
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		WHERE u.id = $1
		GROUP BY u.id
	`, targetID).Scan(
		&user.ID, &user.Email, &user.FirstName, &user.LastName, &user.IsActive, &user.IsEmailVerified,
		&user.MFAEnabled, &user.FailedLoginCount, &user.LockedUntil, &user.LastLoginAt, &user.CreatedAt,
		&rolesJSON, &permsJSON,
	)

	if err != nil {
		httpx.NotFound(w, "User not found")
		return
	}

	_ = json.Unmarshal(rolesJSON, &user.Roles)
	_ = json.Unmarshal(permsJSON, &user.Permissions)

	httpx.OK(w, "User details retrieved successfully", user)
}

type UpdateUserInput struct {
	FirstName *string `json:"first_name"`
	LastName  *string `json:"last_name"`
	IsActive  *bool   `json:"is_active"`
}

func (h *Handler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	targetID, err := uuid.Parse(idStr)
	if err != nil {
		httpx.BadRequest(w, "Invalid user ID", nil)
		return
	}

	var input UpdateUserInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		httpx.BadRequest(w, "Invalid JSON payload", nil)
		return
	}

	_, err = h.service.pool.Exec(r.Context(), `
		UPDATE users
		SET first_name = COALESCE($1, first_name),
		    last_name = COALESCE($2, last_name),
		    is_active = COALESCE($3, is_active),
		    updated_at = NOW()
		WHERE id = $4
	`, input.FirstName, input.LastName, input.IsActive, targetID)

	if err != nil {
		httpx.InternalServerError(w, "Failed to update user profile")
		return
	}

	httpx.OK(w, "User updated successfully", nil)
}

func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	targetID, err := uuid.Parse(idStr)
	if err != nil {
		httpx.BadRequest(w, "Invalid user ID", nil)
		return
	}

	_, err = h.service.pool.Exec(r.Context(), `UPDATE users SET is_active = false, updated_at = NOW() WHERE id = $1`, targetID)
	if err != nil {
		httpx.InternalServerError(w, "Failed to deactivate user")
		return
	}

	httpx.OK(w, "User deactivated successfully", nil)
}
