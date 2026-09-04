package middleware

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Swatantra-66/aegis/internal/httpx"
	"github.com/Swatantra-66/aegis/internal/redisx"
)

type contextKey string

const (
	UserContextKey contextKey = "user_claims"
)

type UserClaims struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
	JTI         string   `json:"jti"`
	FamilyID    string   `json:"family_id,omitempty"`
	jwt.RegisteredClaims
}

// GetUserClaims extracts the UserClaims from the HTTP context.
func GetUserClaims(ctx context.Context) (*UserClaims, bool) {
	claims, ok := ctx.Value(UserContextKey).(*UserClaims)
	return claims, ok
}

// Authenticate verifies the JWT Bearer token and checks Redis token revocation.
func Authenticate(jwtSecret string, redisClient *redisx.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				httpx.Unauthorized(w, "Authentication token is required")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				httpx.Unauthorized(w, "Invalid authorization header format format format")
				return
			}

			tokenString := parts[1]

			claims := &UserClaims{}
			token, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (interface{}, error) {
				if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
				}
				return []byte(jwtSecret), nil
			})

			if err != nil || !token.Valid {
				httpx.Unauthorized(w, "Invalid or expired authentication token")
				return
			}

			// Check Redis Blacklist
			if claims.JTI != "" && redisClient != nil {
				blacklisted, err := redisClient.IsTokenBlacklisted(r.Context(), claims.JTI)
				if err != nil {
					slog.Error("Redis token blacklist check failed", "error", err)
				} else if blacklisted {
					httpx.Unauthorized(w, "Token has been revoked")
					return
				}
			}

			ctx := context.WithValue(r.Context(), UserContextKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// Authorize checks if the authenticated user has a specific permission or super_admin role.
func Authorize(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetUserClaims(r.Context())
			if !ok {
				httpx.Unauthorized(w, "User claims missing from context")
				return
			}

			for _, roleName := range claims.Roles {
				if roleName == "super_admin" {
					next.ServeHTTP(w, r)
					return
				}
			}

			for _, p := range claims.Permissions {
				if p == permission {
					next.ServeHTTP(w, r)
					return
				}
			}

			httpx.Forbidden(w, fmt.Sprintf("Missing required permission: %s", permission))
		})
	}
}

// RequireRole checks if the user possesses at least one of the specified roles.
func RequireRole(allowedRoles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetUserClaims(r.Context())
			if !ok {
				httpx.Unauthorized(w, "User claims missing from context")
				return
			}

			for _, userRole := range claims.Roles {
				if userRole == "super_admin" {
					next.ServeHTTP(w, r)
					return
				}
				for _, allowed := range allowedRoles {
					if userRole == allowed {
						next.ServeHTTP(w, r)
						return
					}
				}
			}

			httpx.Forbidden(w, "Insufficient role privileges")
		})
	}
}

// RateLimiter creates a per-IP / per-route rate limiting middleware backed by Redis.
func RateLimiter(redisClient *redisx.Client, window time.Duration, maxRequests int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if redisClient == nil {
				next.ServeHTTP(w, r)
				return
			}

			ip := r.RemoteAddr
			if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
				ip = strings.Split(forwarded, ",")[0]
			}

			key := fmt.Sprintf("%s:%s", r.URL.Path, strings.TrimSpace(ip))
			count, err := redisClient.IncrementRateLimit(r.Context(), key, window)
			if err != nil {
				slog.Error("Rate limit counter error", "error", err)
				next.ServeHTTP(w, r)
				return
			}

			if count > int64(maxRequests) {
				httpx.TooManyRequests(w, "Too many requests. Please try again later.")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// responseWriterInterceptor wraps http.ResponseWriter to capture status code.
type responseWriterInterceptor struct {
	http.ResponseWriter
	statusCode int
}

func (w *responseWriterInterceptor) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

// RequestLogger logs incoming HTTP requests with latency and status code.
func RequestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		wrapper := &responseWriterInterceptor{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(wrapper, r)

		duration := time.Since(start)
		slog.Info("HTTP Request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", wrapper.statusCode,
			"duration_ms", duration.Milliseconds(),
			"ip", r.RemoteAddr,
		)
	})
}

// Recoverer recovers from internal panics gracefully.
func Recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rerr := recover(); rerr != nil {
				slog.Error("Unhandled HTTP panic recovered", "panic", rerr)
				httpx.InternalServerError(w, "An internal server error occurred")
			}
		}()
		next.ServeHTTP(w, r)
	})
}
