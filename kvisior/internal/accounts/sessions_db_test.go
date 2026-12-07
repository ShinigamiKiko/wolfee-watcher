package accounts

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSessionCredentialRotation(t *testing.T) {
	dsn := os.Getenv("ACCOUNTS_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := NewStore(pool)
	id := "rotation-" + randID(16)
	if _, err := pool.Exec(ctx, `INSERT INTO admin_users(id,username) VALUES($1,$1)`, id); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM admin_users WHERE id=$1`, id)
	login := func(p string) User {
		t.Helper()
		u, err := s.VerifyPassword(ctx, id, p)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if err := s.SetPassword(ctx, id, "test-credential-before"); err != nil {
		t.Fatal(err)
	}
	before := login("test-credential-before")
	session, err := s.CreateSession(ctx, id, before.TerminalSubject, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.LookupSession(ctx, session.ID); err != nil || got.TerminalSubject != before.TerminalSubject {
		t.Fatalf("initial session err=%v", err)
	}
	if err := s.SetPassword(ctx, id, "test-credential-after"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupSession(ctx, session.ID); err == nil {
		t.Fatal("old session survived password reset")
	}
	if _, err := s.CreateSession(ctx, id, before.TerminalSubject, time.Hour); err == nil {
		t.Fatal("stale login acquired a new session")
	}
	after := login("test-credential-after")
	if after.TerminalSubject == before.TerminalSubject {
		t.Fatal("unchanged terminal subject")
	}
	if _, err := s.CreateSession(ctx, id, after.TerminalSubject, time.Hour); err != nil {
		t.Fatal(err)
	}
}
