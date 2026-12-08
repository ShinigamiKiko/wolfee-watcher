module github.com/wolfee-watcher/pkg/alerts

go 1.25.0

require (
	github.com/jackc/pgx/v5 v5.5.4
	github.com/twmb/franz-go v1.18.0
	github.com/wolfee-watcher/pkg/env v0.0.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20221227161230-091c0ba34f0a // indirect
	github.com/jackc/puddle/v2 v2.2.1 // indirect
	github.com/klauspost/compress v1.17.8 // indirect
	github.com/pierrec/lz4/v4 v4.1.21 // indirect
	github.com/twmb/franz-go/pkg/kmsg v1.9.0 // indirect
	golang.org/x/crypto v0.23.0 // indirect
	golang.org/x/sync v0.1.0 // indirect
	golang.org/x/text v0.15.0 // indirect
)

replace github.com/wolfee-watcher/pkg/env => ../env

require github.com/wolfee-watcher/pkg/policy v0.0.0

replace github.com/wolfee-watcher/pkg/policy => ../policy
