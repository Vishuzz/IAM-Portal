package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/cors"

	"github.com/Swatantra-66/aegis/internal/config"
	"github.com/Swatantra-66/aegis/internal/httpx"
	"github.com/Swatantra-66/aegis/internal/middleware"
	"github.com/Swatantra-66/aegis/internal/modules/audit"
	"github.com/Swatantra-66/aegis/internal/modules/auth"
	"github.com/Swatantra-66/aegis/internal/modules/mfa"
	"github.com/Swatantra-66/aegis/internal/modules/roles"
	"github.com/Swatantra-66/aegis/internal/modules/users"
	"github.com/Swatantra-66/aegis/internal/redisx"
)

func NewRouter(cfg *config.Config, pool *pgxpool.Pool, redisClient *redisx.Client) http.Handler {
	r := chi.NewRouter()

	// ── Global Middleware Stack ────────────────────────
	r.Use(chiMiddleware.RealIP)
	r.Use(middleware.RequestLogger)
	r.Use(middleware.Recoverer)

	// Security Headers (Helmet Equivalent)
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-XSS-Protection", "1; mode=block")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			next.ServeHTTP(w, r)
		})
	})

	// CORS Configuration
	corsMiddleware := cors.New(cors.Options{
		AllowedOrigins:   []string{cfg.App.URL, "http://localhost:5173", "http://localhost:3000"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"},
		AllowCredentials: true,
		MaxAge:           300,
	})
	r.Use(corsMiddleware.Handler)

	// ── Services & Handlers Initialization ────────────
	auditService := audit.NewService(pool)
	auditHandler := audit.NewHandler(auditService)

	authService := auth.NewService(pool, redisClient, auditService, cfg)
	authHandler := auth.NewHandler(authService)

	mfaService := mfa.NewService(pool, auditService, cfg.MFA)
	mfaHandler := mfa.NewHandler(mfaService)

	usersService := users.NewService(pool, auditService)
	usersHandler := users.NewHandler(usersService)

	rolesService := roles.NewService(pool, auditService)
	rolesHandler := roles.NewHandler(rolesService)

	// ── Health Check Endpoint ─────────────────────────
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		dbHealthy := pool.Ping(r.Context()) == nil
		redisHealthy := true
		if redisClient != nil {
			redisHealthy = redisClient.HealthCheck(r.Context()) == nil
		}

		status := "healthy"
		statusCode := http.StatusOK
		if !dbHealthy || !redisHealthy {
			status = "degraded"
			statusCode = http.StatusServiceUnavailable
		}

		httpx.JSON(w, statusCode, map[string]interface{}{
			"status": status,
			"services": map[string]string{
				"database": map[bool]string{true: "connected", false: "disconnected"}[dbHealthy],
				"redis":    map[bool]string{true: "connected", false: "disconnected"}[redisHealthy],
			},
		})
	})

	// ── API Router v1 Group ───────────────────────────
	r.Route("/api/v1", func(r chi.Router) {
		// Rate Limiter
		authLimiter := middleware.RateLimiter(redisClient, config.RateLimits.Auth.Window, config.RateLimits.Auth.Max)
		apiLimiter := middleware.RateLimiter(redisClient, config.RateLimits.APIAuthenticated.Window, config.RateLimits.APIAuthenticated.Max)

		// Auth Module Routes
		r.Route("/auth", func(r chi.Router) {
			r.With(authLimiter).Post("/register", authHandler.Register)
			r.With(authLimiter).Post("/login", authHandler.Login)
			r.Post("/refresh", authHandler.Refresh)
			r.With(middleware.Authenticate(cfg.JWT.Secret, redisClient)).Post("/logout", authHandler.Logout)
		})

		// Users Module Routes
		r.Route("/users", func(r chi.Router) {
			r.Use(middleware.Authenticate(cfg.JWT.Secret, redisClient))
			r.Use(apiLimiter)

			r.Get("/me", usersHandler.GetMe)
			r.With(middleware.Authorize("user:read")).Get("/", usersHandler.ListUsers)
			r.With(middleware.Authorize("user:read")).Get("/{id}", usersHandler.GetUserByID)
			r.With(middleware.Authorize("user:update")).Patch("/{id}", usersHandler.UpdateUser)
			r.With(middleware.Authorize("user:delete")).Delete("/{id}", usersHandler.DeleteUser)
		})

		// Roles & RBAC Module Routes
		r.Route("/roles", func(r chi.Router) {
			r.Use(middleware.Authenticate(cfg.JWT.Secret, redisClient))
			r.Use(apiLimiter)

			r.With(middleware.Authorize("role:read")).Get("/permissions", rolesHandler.ListPermissions)
			r.With(middleware.Authorize("role:read")).Get("/", rolesHandler.ListRoles)
			r.With(middleware.Authorize("role:read")).Get("/{id}", rolesHandler.GetRoleByID)
			r.With(middleware.Authorize("role:create")).Post("/", rolesHandler.CreateRole)
			r.With(middleware.Authorize("role:delete")).Delete("/{id}", rolesHandler.DeleteRole)
		})

		// MFA Module Routes
		r.Route("/mfa", func(r chi.Router) {
			r.Post("/validate", mfaHandler.Validate)

			r.Group(func(r chi.Router) {
				r.Use(middleware.Authenticate(cfg.JWT.Secret, redisClient))
				r.Post("/setup", mfaHandler.Setup)
				r.Post("/verify", mfaHandler.Verify)
				r.Delete("/disable", mfaHandler.Disable)
			})
		})

		// Audit Logs Module Routes
		r.Route("/audit", func(r chi.Router) {
			r.Use(middleware.Authenticate(cfg.JWT.Secret, redisClient))
			r.With(middleware.Authorize("audit:read")).Get("/", auditHandler.GetAuditLogs)
			r.With(middleware.Authorize("audit:verify")).Get("/verify", auditHandler.VerifyIntegrity)
		})
	})

	return r
}
