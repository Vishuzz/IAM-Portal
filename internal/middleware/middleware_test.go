package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Swatantra-66/aegis/internal/middleware"
)

func TestAuthenticateMiddleware(t *testing.T) {
	jwtSecret := "super_secret_jwt_testing_key_32bytes!"

	claims := middleware.UserClaims{
		UserID:      "11111111-1111-1111-1111-111111111111",
		Email:       "test@example.com",
		Roles:       []string{"user"},
		Permissions: []string{"user:read"},
		JTI:         "jti_12345",
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenStr, err := token.SignedString([]byte(jwtSecret))
	if err != nil {
		t.Fatalf("Failed to sign test token: %v", err)
	}

	handler := middleware.Authenticate(jwtSecret, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userClaims, ok := middleware.GetUserClaims(r.Context())
		if !ok || userClaims.Email != "test@example.com" {
			t.Fatalf("Expected valid user claims in context, got %+v", userClaims)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/api/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK, got %d", rec.Code)
	}
}
