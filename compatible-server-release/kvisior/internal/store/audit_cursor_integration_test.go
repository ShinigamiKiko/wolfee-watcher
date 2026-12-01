package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditCursorCommitOrderIntegration(t *testing.T) {
	dsn:=os.Getenv("AUDIT_CURSOR_TEST_DSN"); if dsn=="" { t.Skip("AUDIT_CURSOR_TEST_DSN not set") }
	ctx:=context.Background(); pool,err:=pgxpool.New(ctx,dsn);if err!=nil { t.Fatal(err) };defer pool.Close()
	_,err=pool.Exec(ctx,`CREATE TABLE audit_events (id bigserial primary key, ts timestamptz, "user" text, kind text, ns text, resource text, data jsonb, event_id text unique)`);if err!=nil { t.Fatal(err) }
	tx,err:=pool.Begin(ctx);if err!=nil { t.Fatal(err) };defer tx.Rollback(ctx)
	if _,err=tx.Exec(ctx,`SELECT pg_advisory_xact_lock(874120902)`);err!=nil { t.Fatal(err) }
	if _,err=tx.Exec(ctx,`INSERT INTO audit_events(ts,data,event_id) VALUES (now(),'{"id":"first"}','first')`);err!=nil { t.Fatal(err) }
	done:=make(chan error,1);s:=&Store{pool:pool}
	go func(){ done<-s.InsertAuditEvent(ctx,json.RawMessage(`{"id":"second"}`)) }()
	select { case err:=<-done:t.Fatalf("writer did not wait for first transaction: %v",err);case <-time.After(150*time.Millisecond): }
	if err:=tx.Commit(ctx);err!=nil { t.Fatal(err) }
	select { case err:=<-done:if err!=nil { t.Fatal(err) };case <-time.After(5*time.Second):t.Fatal("writer did not finish") }
	events,_,err:=s.QueryAuditEventsSince(ctx,"0",10);if err!=nil { t.Fatal(err) }
	var first map[string]string
	if len(events)!=2 { t.Fatalf("unexpected event count: %d",len(events)) }
	if err:=json.Unmarshal(events[0],&first);err!=nil || first["id"]!="first" { t.Fatalf("unexpected first event: %s",events[0]) }
}
