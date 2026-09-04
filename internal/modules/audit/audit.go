package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Swatantra-66/aegis/internal/crypto"
	"github.com/Swatantra-66/aegis/internal/httpx"
)

type AuditLog struct {
	ID           int64           `json:"id"`
	ActorID      *uuid.UUID      `json:"actor_id"`
	ActorEmail   *string         `json:"actor_email"`
	Action       string          `json:"action"`
	ResourceType *string         `json:"resource_type"`
	ResourceID   *string         `json:"resource_id"`
	OldData      json.RawMessage `json:"old_data"`
	NewData      json.RawMessage `json:"new_data"`
	IPAddress    *string         `json:"ip_address"`
	UserAgent    *string         `json:"user_agent"`
	Checksum     string          `json:"checksum"`
	CreatedAt    time.Time       `json:"created_at"`
}

type Service struct {
	pool *pgxpool.Pool
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// Log creates an append-only, tamper-evident audit record with SHA-256 hash chaining.
func (s *Service) Log(ctx context.Context, actorID *uuid.UUID, actorEmail *string, action string, resourceType, resourceID *string, oldData, newData interface{}, ip, userAgent *string) (*AuditLog, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var prevChecksum string
	err = tx.QueryRow(ctx, `SELECT checksum FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&prevChecksum)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}

	now := time.Now().UTC()
	timestampStr := now.Format(time.RFC3339)

	actorIDStr := ""
	if actorID != nil {
		actorIDStr = actorID.String()
	}
	resIDStr := ""
	if resourceID != nil {
		resIDStr = *resourceID
	}

	checksum := crypto.GenerateAuditChecksum(action, actorIDStr, resIDStr, timestampStr, prevChecksum)

	var oldJSON, newJSON []byte
	if oldData != nil {
		oldJSON, _ = json.Marshal(oldData)
	}
	if newData != nil {
		newJSON, _ = json.Marshal(newData)
	}

	var log AuditLog
	err = tx.QueryRow(ctx, `
		INSERT INTO audit_logs (
			actor_id, actor_email, action, resource_type, resource_id,
			old_data, new_data, ip_address, user_agent, checksum, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id, actor_id, actor_email, action, resource_type, resource_id, old_data, new_data, ip_address, user_agent, checksum, created_at
	`, actorID, actorEmail, action, resourceType, resourceID, oldJSON, newJSON, ip, userAgent, checksum, now).Scan(
		&log.ID, &log.ActorID, &log.ActorEmail, &log.Action, &log.ResourceType,
		&log.ResourceID, &log.OldData, &log.NewData, &log.IPAddress, &log.UserAgent,
		&log.Checksum, &log.CreatedAt,
	)

	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &log, nil
}

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

// GetAuditLogs lists audit logs with pagination and filters.
func (h *Handler) GetAuditLogs(w http.ResponseWriter, r *http.Request) {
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

	action := query.Get("action")
	actorID := query.Get("actor_id")

	var total int64
	countErr := h.service.pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM audit_logs`).Scan(&total)
	if countErr != nil {
		httpx.InternalServerError(w, "Failed to query audit log count")
		return
	}

	rows, err := h.service.pool.Query(r.Context(), `
		SELECT id, actor_id, actor_email, action, resource_type, resource_id, old_data, new_data, ip_address, user_agent, checksum, created_at
		FROM audit_logs
		WHERE ($1::text = '' OR action = $1)
		  AND ($2::text = '' OR actor_id::text = $2)
		ORDER BY id DESC
		LIMIT $3 OFFSET $4
	`, action, actorID, limit, offset)

	if err != nil {
		httpx.InternalServerError(w, "Failed to query audit logs")
		return
	}
	defer rows.Close()

	logs := make([]AuditLog, 0)
	for rows.Next() {
		var l AuditLog
		err := rows.Scan(
			&l.ID, &l.ActorID, &l.ActorEmail, &l.Action, &l.ResourceType,
			&l.ResourceID, &l.OldData, &l.NewData, &l.IPAddress, &l.UserAgent,
			&l.Checksum, &l.CreatedAt,
		)
		if err != nil {
			httpx.InternalServerError(w, "Error scanning audit logs")
			return
		}
		logs = append(logs, l)
	}

	totalPages := int((total + int64(limit) - 1) / int64(limit))
	meta := httpx.PaginationMeta{
		Page:       page,
		Limit:      limit,
		Total:      total,
		TotalPages: totalPages,
	}

	httpx.OKWithMeta(w, "Audit logs retrieved successfully", logs, meta)
}

// VerifyIntegrity checks the continuous SHA-256 hash chain across all audit logs.
func (h *Handler) VerifyIntegrity(w http.ResponseWriter, r *http.Request) {
	rows, err := h.service.pool.Query(r.Context(), `
		SELECT id, actor_id, action, resource_id, checksum, created_at
		FROM audit_logs
		ORDER BY id ASC
	`)
	if err != nil {
		httpx.InternalServerError(w, "Failed to fetch audit log chain")
		return
	}
	defer rows.Close()

	prevChecksum := ""
	tampered := false
	var tamperedID int64
	totalVerified := 0

	for rows.Next() {
		var id int64
		var actorID *uuid.UUID
		var action, resourceID, checksum string
		var createdAt time.Time

		if err := rows.Scan(&id, &actorID, &action, &resourceID, &checksum, &createdAt); err != nil {
			httpx.InternalServerError(w, "Error processing audit log verification")
			return
		}

		actorIDStr := ""
		if actorID != nil {
			actorIDStr = actorID.String()
		}
		timestampStr := createdAt.UTC().Format(time.RFC3339)

		expectedChecksum := crypto.GenerateAuditChecksum(action, actorIDStr, resourceID, timestampStr, prevChecksum)

		if !crypto.ConstantTimeCompare(checksum, expectedChecksum) {
			tampered = true
			tamperedID = id
			break
		}

		prevChecksum = checksum
		totalVerified++
	}

	if tampered {
		httpx.JSON(w, http.StatusOK, map[string]interface{}{
			"success": false,
			"valid":   false,
			"message": "TAMPERING DETECTED: Audit log hash chain integrity compromised",
			"details": map[string]interface{}{
				"first_corrupted_id": tamperedID,
				"logs_verified":      totalVerified,
			},
		})
		return
	}

	httpx.OK(w, "Audit chain integrity verified successfully", map[string]interface{}{
		"valid":         true,
		"logs_verified": totalVerified,
	})
}
