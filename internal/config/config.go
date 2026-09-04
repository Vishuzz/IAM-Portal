package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// AppConfig describes the running application's identity.
type AppConfig struct {
	Name string
	URL  string
}

// DBConfig holds PostgreSQL connection settings.
type DBConfig struct {
	Host     string
	Port     int
	Name     string
	User     string
	Password string
	SSLMode  string
}

// RedisConfig holds the Redis connection URL.
type RedisConfig struct {
	URL string
}

// JWTConfig holds signing secrets and token lifetimes.
type JWTConfig struct {
	Secret        string
	RefreshSecret string
	AccessExpiry  string
	RefreshExpiry string
}

// MFAConfig holds the key used to encrypt TOTP secrets at rest.
type MFAConfig struct {
	EncryptionKey string
}

// RateLimitConfig holds the global fallback rate limit.
type RateLimitConfig struct {
	WindowMs    int
	MaxRequests int
}

// LoggingConfig holds logger settings.
type LoggingConfig struct {
	Level string
}

// Config is the validated, immutable application configuration. Read it from
// here instead of touching os.Getenv anywhere else in the codebase.
type Config struct {
	Env       string
	Port      int
	App       AppConfig
	DB        DBConfig
	Redis     RedisConfig
	JWT       JWTConfig
	MFA       MFAConfig
	RateLimit RateLimitConfig
	Logging   LoggingConfig
}

// IsProduction reports whether the app runs with production semantics.
func (c *Config) IsProduction() bool { return c.Env == "production" }

// IsDevelopment reports whether the app runs in development mode. Development
// mode relaxes a few responses (e.g. reset tokens are echoed back).
func (c *Config) IsDevelopment() bool { return c.Env == "development" }

// IsTest reports whether the app runs under the test environment.
func (c *Config) IsTest() bool { return c.Env == "test" }

// DSN renders the PostgreSQL connection string for pgx. Credentials are
// percent-encoded so passwords containing "@" or "/" cannot corrupt the URL.
func (c *Config) DSN() string {
	return fmt.Sprintf(
		"postgres://%s@%s/%s?sslmode=%s",
		url.UserPassword(c.DB.User, c.DB.Password).String(),
		fmt.Sprintf("%s:%d", c.DB.Host, c.DB.Port),
		url.PathEscape(c.DB.Name),
		url.QueryEscape(c.DB.SSLMode),
	)
}

// ValidationError aggregates every environment problem found in one pass, so
// the operator can fix them all at once (Joi's abortEarly: false behaviour).
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("\n❌ Environment validation failed:\n\n")
	for _, p := range e.Problems {
		fmt.Fprintf(&b, "  → %s\n", p)
	}
	b.WriteString("\n  See .env.example for required variables.\n")
	return b.String()
}

// validator accumulates problems while reading the environment.
type validator struct {
	problems []string
}

func (v *validator) add(format string, args ...any) {
	v.problems = append(v.problems, fmt.Sprintf(format, args...))
}

// requiredString reads a variable that must be set and non-blank.
func (v *validator) requiredString(key, missing string) string {
	raw, ok := os.LookupEnv(key)
	if !ok {
		v.add("%s", missing)
		return ""
	}
	if strings.TrimSpace(raw) == "" {
		v.add("%q is not allowed to be empty", key)
		return ""
	}
	return raw
}

// requiredSecret reads a variable that must be set and at least min bytes long.
func (v *validator) requiredSecret(key, missing, tooShort string, min int) string {
	raw, ok := os.LookupEnv(key)
	if !ok {
		v.add("%s", missing)
		return ""
	}
	if raw == "" {
		v.add("%q is not allowed to be empty", key)
		return ""
	}
	if len(raw) < min {
		v.add("%s", tooShort)
	}
	return raw
}

// requiredAllowEmpty reads a variable that must be present but may be blank —
// a blank database password is a legitimate local-development setup.
func (v *validator) requiredAllowEmpty(key, missing string) string {
	raw, ok := os.LookupEnv(key)
	if !ok {
		v.add("%s", missing)
		return ""
	}
	return raw
}

// enum reads an optional variable constrained to a fixed set of values.
func (v *validator) enum(key, def string, allowed ...string) string {
	got := optionalString(key, def)
	for _, a := range allowed {
		if got == a {
			return got
		}
	}
	v.add("%q must be one of [%s]", key, strings.Join(allowed, ", "))
	return def
}

// number reads an optional integer variable.
func (v *validator) number(key string, def int) int {
	raw := optionalString(key, "")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		v.add("%q must be a number", key)
		return def
	}
	return n
}

// port reads an optional TCP port variable.
func (v *validator) port(key string, def int) int {
	raw := optionalString(key, "")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 65535 {
		v.add("%q must be a valid port", key)
		return def
	}
	return n
}

// uri reads an optional absolute URL variable.
func (v *validator) uri(key, def string) string {
	raw := optionalString(key, def)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		v.add("%q must be a valid uri", key)
		return def
	}
	return raw
}

// optionalString returns the variable's value, falling back to def when the
// variable is unset or blank.
func optionalString(key, def string) string {
	if raw, ok := os.LookupEnv(key); ok && raw != "" {
		return raw
	}
	return def
}

// Load reads .env when present, validates the environment and returns the
// resulting configuration. Values already exported by the process win over
// .env entries, which is what containerised deployments expect.
func Load() (*Config, error) {
	_ = godotenv.Load()

	// The Node service keyed off NODE_ENV. APP_ENV is accepted as a clearer
	// alias so existing .env files and compose stacks keep working untouched.
	if _, ok := os.LookupEnv("NODE_ENV"); !ok {
		if alias, ok := os.LookupEnv("APP_ENV"); ok {
			_ = os.Setenv("NODE_ENV", alias)
		}
	}

	v := &validator{}
	cfg := &Config{
		Env:  v.enum("NODE_ENV", "development", "development", "production", "test"),
		Port: v.port("PORT", 3000),
		App: AppConfig{
			Name: optionalString("APP_NAME", "IAM-Portal"),
			URL:  v.uri("APP_URL", "http://localhost:3000"),
		},
	}

	cfg.DB = DBConfig{
		Host:     v.requiredString("DB_HOST", `DB_HOST is required (e.g., "localhost")`),
		Port:     v.port("DB_PORT", 5432),
		Name:     v.requiredString("DB_NAME", `DB_NAME is required (e.g., "iam_portal")`),
		User:     v.requiredString("DB_USER", `DB_USER is required (e.g., "postgres")`),
		Password: v.requiredAllowEmpty("DB_PASSWORD", "DB_PASSWORD is required"),
		SSLMode:  optionalString("DB_SSLMODE", "disable"),
	}

	cfg.Redis = RedisConfig{
		URL: v.requiredString("REDIS_URL", `REDIS_URL is required (e.g., "redis://localhost:6379")`),
	}

	cfg.JWT = JWTConfig{
		Secret: v.requiredSecret("JWT_SECRET",
			"JWT_SECRET is required",
			"JWT_SECRET must be at least 32 characters for security", 32),
		RefreshSecret: v.requiredSecret("JWT_REFRESH_SECRET",
			"JWT_REFRESH_SECRET is required",
			"JWT_REFRESH_SECRET must be at least 32 characters for security", 32),
		AccessExpiry:  optionalString("JWT_ACCESS_EXPIRY", "15m"),
		RefreshExpiry: optionalString("JWT_REFRESH_EXPIRY", "7d"),
	}

	cfg.MFA = MFAConfig{
		EncryptionKey: v.requiredSecret("MFA_ENCRYPTION_KEY",
			"MFA_ENCRYPTION_KEY is required",
			"MFA_ENCRYPTION_KEY must be at least 32 characters for security", 32),
	}

	cfg.RateLimit = RateLimitConfig{
		WindowMs:    v.number("RATE_LIMIT_WINDOW_MS", 900000),
		MaxRequests: v.number("RATE_LIMIT_MAX_REQUESTS", 100),
	}

	cfg.Logging = LoggingConfig{
		Level: v.enum("LOG_LEVEL", "debug",
			"error", "warn", "info", "http", "verbose", "debug", "silly"),
	}

	if len(v.problems) > 0 {
		return nil, &ValidationError{Problems: v.problems}
	}
	return cfg, nil
}

// MustLoad returns the validated configuration or prints every problem and
// exits with status 1. The server refuses to start on a bad environment.
func MustLoad() *Config {
	cfg, err := Load()
	if err != nil {
		fmt.Fprint(os.Stderr, err.Error())
		os.Exit(1)
	}
	return cfg
}
