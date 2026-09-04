package roles

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Swatantra-66/aegis/internal/httpx"
	"github.com/Swatantra-66/aegis/internal/modules/audit"
)

type Permission struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description *string   `json:"description"`
	Resource    string    `json:"resource"`
	Action      string    `json:"action"`
}

type Role struct {
	ID           uuid.UUID    `json:"id"`
	Name         string       `json:"name"`
	Description  *string      `json:"description"`
	IsSystemRole bool         `json:"is_system_role"`
	Permissions  []Permission `json:"permissions"`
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

func (h *Handler) ListPermissions(w http.ResponseWriter, r *http.Request) {
	rows, err := h.service.pool.Query(r.Context(), `
		SELECT id, name, description, resource, action FROM permissions ORDER BY resource, action
	`)
	if err != nil {
		httpx.InternalServerError(w, "Failed to retrieve permissions")
		return
	}
	defer rows.Close()

	perms := make([]Permission, 0)
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Resource, &p.Action); err != nil {
			httpx.InternalServerError(w, "Error reading permissions")
			return
		}
		perms = append(perms, p)
	}

	httpx.OK(w, "Permissions retrieved successfully", perms)
}

func (h *Handler) ListRoles(w http.ResponseWriter, r *http.Request) {
	rows, err := h.service.pool.Query(r.Context(), `
		SELECT r.id, r.name, r.description, r.is_system_role,
		       COALESCE(json_agg(
		         json_build_object('id', p.id, 'name', p.name, 'resource', p.resource, 'action', p.action)
		       ) FILTER (WHERE p.id IS NOT NULL), '[]') AS permissions
		FROM roles r
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		GROUP BY r.id
		ORDER BY r.name ASC
	`)
	if err != nil {
		httpx.InternalServerError(w, "Failed to retrieve roles")
		return
	}
	defer rows.Close()

	rolesList := make([]Role, 0)
	for rows.Next() {
		var r Role
		var permsJSON []byte
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.IsSystemRole, &permsJSON); err != nil {
			httpx.InternalServerError(w, "Error reading roles")
			return
		}
		_ = json.Unmarshal(permsJSON, &r.Permissions)
		rolesList = append(rolesList, r)
	}

	httpx.OK(w, "Roles retrieved successfully", rolesList)
}

func (h *Handler) GetRoleByID(w http.ResponseWriter, r *http.Request) {
	roleIDStr := chi.URLParam(r, "id")
	roleID, err := uuid.Parse(roleIDStr)
	if err != nil {
		httpx.BadRequest(w, "Invalid role ID format", nil)
		return
	}

	var role Role
	var permsJSON []byte
	err = h.service.pool.QueryRow(r.Context(), `
		SELECT r.id, r.name, r.description, r.is_system_role,
		       COALESCE(json_agg(
		         json_build_object('id', p.id, 'name', p.name, 'resource', p.resource, 'action', p.action)
		       ) FILTER (WHERE p.id IS NOT NULL), '[]') AS permissions
		FROM roles r
		LEFT JOIN role_permissions rp ON r.id = rp.role_id
		LEFT JOIN permissions p ON rp.permission_id = p.id
		WHERE r.id = $1
		GROUP BY r.id
	`, roleID).Scan(&role.ID, &role.Name, &role.Description, &role.IsSystemRole, &permsJSON)

	if err != nil {
		httpx.NotFound(w, "Role not found")
		return
	}
	_ = json.Unmarshal(permsJSON, &role.Permissions)

	httpx.OK(w, "Role retrieved successfully", role)
}

type CreateRoleInput struct {
	Name        string   `json:"name"`
	Description *string  `json:"description"`
	Permissions []string `json:"permissions"`
}

func (h *Handler) CreateRole(w http.ResponseWriter, r *http.Request) {
	var input CreateRoleInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Name == "" {
		httpx.BadRequest(w, "Invalid request body. Name is required.", nil)
		return
	}

	var roleID uuid.UUID
	err := h.service.pool.QueryRow(r.Context(), `
		INSERT INTO roles (name, description, is_system_role)
		VALUES ($1, $2, false)
		RETURNING id
	`, input.Name, input.Description).Scan(&roleID)

	if err != nil {
		httpx.Conflict(w, "Role name already exists")
		return
	}

	httpx.Created(w, "Role created successfully", map[string]interface{}{
		"id":   roleID,
		"name": input.Name,
	})
}

func (h *Handler) DeleteRole(w http.ResponseWriter, r *http.Request) {
	roleIDStr := chi.URLParam(r, "id")
	roleID, err := uuid.Parse(roleIDStr)
	if err != nil {
		httpx.BadRequest(w, "Invalid role ID", nil)
		return
	}

	var isSystem bool
	err = h.service.pool.QueryRow(r.Context(), `SELECT is_system_role FROM roles WHERE id = $1`, roleID).Scan(&isSystem)
	if err != nil {
		httpx.NotFound(w, "Role not found")
		return
	}
	if isSystem {
		httpx.Forbidden(w, "System roles cannot be deleted")
		return
	}

	_, err = h.service.pool.Exec(r.Context(), `DELETE FROM roles WHERE id = $1`, roleID)
	if err != nil {
		httpx.InternalServerError(w, "Failed to delete role")
		return
	}

	httpx.OK(w, "Role deleted successfully", nil)
}
