package env

import (
	"testing"
	"time"
)

func TestInt(t *testing.T) {
	cases := []struct {
		val  string
		want int
	}{
		{"", 42},
		{"7", 7},
		{" 7 ", 7},
		{"0", 42},
		{"-3", 42},
		{"abc", 42},
	}
	for _, c := range cases {
		t.Setenv("ENV_TEST_INT", c.val)
		if got := Int("ENV_TEST_INT", 42); got != c.want {
			t.Errorf("Int(%q) = %d, want %d", c.val, got, c.want)
		}
	}
}

func TestNonNegInt(t *testing.T) {
	t.Setenv("ENV_TEST_INT", "0")
	if got := NonNegInt("ENV_TEST_INT", 5); got != 0 {
		t.Errorf("NonNegInt(0) = %d, want 0", got)
	}
	t.Setenv("ENV_TEST_INT", "-1")
	if got := NonNegInt("ENV_TEST_INT", 5); got != 5 {
		t.Errorf("NonNegInt(-1) = %d, want 5", got)
	}
}

func TestBool(t *testing.T) {
	cases := []struct {
		val  string
		def  bool
		want bool
	}{
		{"", true, true},
		{"1", false, true},
		{"TRUE", false, true},
		{"on", false, true},
		{"0", true, false},
		{"off", true, false},
		{"maybe", true, true},
	}
	for _, c := range cases {
		t.Setenv("ENV_TEST_BOOL", c.val)
		if got := Bool("ENV_TEST_BOOL", c.def); got != c.want {
			t.Errorf("Bool(%q, %v) = %v, want %v", c.val, c.def, got, c.want)
		}
	}
}

func TestDuration(t *testing.T) {
	cases := []struct {
		val  string
		want time.Duration
	}{
		{"", time.Minute},
		{"30", 30 * time.Second},
		{"1500ms", 1500 * time.Millisecond},
		{"0", time.Minute},
		{"soon", time.Minute},
	}
	for _, c := range cases {
		t.Setenv("ENV_TEST_DUR", c.val)
		if got := Duration("ENV_TEST_DUR", time.Minute); got != c.want {
			t.Errorf("Duration(%q) = %v, want %v", c.val, got, c.want)
		}
	}
}
