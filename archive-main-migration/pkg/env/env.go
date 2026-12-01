// Package env reads configuration from environment variables with defaults.
package env

import (
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

const HoneypotRetentionKey = "HONEYPOT_EVENT_RETENTION_DAYS"

const HoneypotRetentionDefaultDays = 30

func Str(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func Int(key string, def int) int {
	return intAtLeast(key, def, 1)
}

func NonNegInt(key string, def int) int {
	return intAtLeast(key, def, 0)
}

func Bool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "":
		return def
	case "1", "t", "true", "yes", "on":
		return true
	case "0", "f", "false", "no", "off":
		return false
	}
	invalid(key, v, def)
	return def
}

func Duration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	invalid(key, v, def.String())
	return def
}

func Days(key string, def int) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil || n < 1 {
		n = def
	}
	return time.Duration(n) * 24 * time.Hour
}

func HoneypotRetention() time.Duration {
	return Days(HoneypotRetentionKey, HoneypotRetentionDefaultDays)
}

func intAtLeast(key string, def, floor int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < floor {
		invalid(key, v, def)
		return def
	}
	return n
}

func invalid(key, value string, def any) {
	slog.Warn("invalid_env",
		"component", "pkg/env",
		"key", key,
		"value", value,
		"default", def)
}
