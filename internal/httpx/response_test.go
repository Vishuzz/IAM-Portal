package httpx_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Swatantra-66/aegis/internal/httpx"
)

func TestJSONResponseHelpers(t *testing.T) {
	t.Run("OK Response", func(t *testing.T) {
		rec := httptest.NewRecorder()
		httpx.OK(rec, "Success message", map[string]string{"foo": "bar"})

		if rec.Code != http.StatusOK {
			t.Fatalf("Expected status 200, got %d", rec.Code)
		}

		var body httpx.APIResponse
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("Failed to decode JSON body: %v", err)
		}

		if !body.Success || body.Message != "Success message" {
			t.Fatalf("Unexpected response payload: %+v", body)
		}
	})

	t.Run("BadRequest Error Response", func(t *testing.T) {
		rec := httptest.NewRecorder()
		httpx.BadRequest(rec, "Invalid payload", nil)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Expected status 400, got %d", rec.Code)
		}

		var body httpx.APIErrorResponse
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("Failed to decode error response: %v", err)
		}

		if body.Success || body.Error.Code != "BAD_REQUEST" {
			t.Fatalf("Unexpected error payload: %+v", body)
		}
	})
}
