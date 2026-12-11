module github.com/wolfee-watcher/kvisior

go 1.25.0

require (
	github.com/jackc/pgx/v5 v5.5.4
	github.com/twmb/franz-go v1.18.0
	github.com/twmb/franz-go/pkg/kadm v1.14.0
	github.com/wolfee-watcher/pkg/alerts v0.0.0
	github.com/wolfee-watcher/pkg/alerts/runtimewire v0.0.0
	github.com/wolfee-watcher/pkg/auditrules v0.0.0
	github.com/wolfee-watcher/pkg/authz v0.0.0
	github.com/wolfee-watcher/pkg/env v0.0.0
	github.com/wolfee-watcher/pkg/logging v0.0.0
	github.com/wolfee-watcher/pkg/mtls v0.0.0
	github.com/wolfee-watcher/pkg/policy v0.0.0
	golang.org/x/crypto v0.48.0
	golang.org/x/net v0.51.0
	google.golang.org/grpc v1.81.1
	google.golang.org/protobuf v1.36.11
	k8s.io/api v0.32.3
	k8s.io/apimachinery v0.32.3
	k8s.io/client-go v0.32.3
	k8s.io/utils v0.0.0-20241104100929-3ea5e8cea738
)

require (
	github.com/moby/spdystream v0.5.0 // indirect
	github.com/mxk/go-flowrate v0.0.0-20140419014527-cca7078d478f // indirect
	github.com/wolfee-watcher/pkg/httputil v0.0.0 // indirect
)

require (
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/emicklei/go-restful/v3 v3.11.0 // indirect
	github.com/fxamacker/cbor/v2 v2.7.0 // indirect
	github.com/go-logr/logr v1.4.3 // indirect
	github.com/go-openapi/jsonpointer v0.21.0 // indirect
	github.com/go-openapi/jsonreference v0.20.2 // indirect
	github.com/go-openapi/swag v0.23.0 // indirect
	github.com/gogo/protobuf v1.3.2 // indirect
	github.com/golang/protobuf v1.5.4 // indirect
	github.com/google/gnostic-models v0.6.8 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/google/gofuzz v1.2.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/gorilla/websocket v1.5.3
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20221227161230-091c0ba34f0a // indirect
	github.com/jackc/puddle/v2 v2.2.1 // indirect
	github.com/josharian/intern v1.0.0 // indirect
	github.com/json-iterator/go v1.1.12 // indirect
	github.com/klauspost/compress v1.17.11
	github.com/mailru/easyjson v0.7.7 // indirect
	github.com/modern-go/concurrent v0.0.0-20180306012644-bacd9c7ef1dd // indirect
	github.com/modern-go/reflect2 v1.0.2 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pierrec/lz4/v4 v4.1.21 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/spf13/pflag v1.0.5 // indirect
	github.com/twmb/franz-go/pkg/kmsg v1.9.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/oauth2 v0.36.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.42.0 // indirect
	golang.org/x/term v0.40.0 // indirect
	golang.org/x/text v0.34.0 // indirect
	golang.org/x/time v0.7.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260226221140-a57be14db171 // indirect
	gopkg.in/evanphx/json-patch.v4 v4.12.0 // indirect
	gopkg.in/inf.v0 v0.9.1 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
	k8s.io/klog/v2 v2.130.1 // indirect
	k8s.io/kube-openapi v0.0.0-20241105132330-32ad38e42d3f // indirect
	sigs.k8s.io/json v0.0.0-20241010143419-9aa6b5e7a4b3 // indirect
	sigs.k8s.io/structured-merge-diff/v4 v4.4.2 // indirect
	sigs.k8s.io/yaml v1.4.0 // indirect
)

replace (
	github.com/wolfee-watcher/pkg/alerts => ../pkg/alerts
	github.com/wolfee-watcher/pkg/auditrules => ../pkg/auditrules
	github.com/wolfee-watcher/pkg/authz => ../pkg/authz
	github.com/wolfee-watcher/pkg/env => ../pkg/env
	github.com/wolfee-watcher/pkg/logging => ../pkg/logging
	github.com/wolfee-watcher/pkg/mtls => ../pkg/mtls
	github.com/wolfee-watcher/pkg/policy => ../pkg/policy
)

replace github.com/wolfee-watcher/pkg/alerts/runtimewire => ../pkg/alerts/runtimewire
require github.com/wolfee-watcher/anomaly-detector v0.0.0

replace github.com/wolfee-watcher/anomaly-detector => ../anomaly

replace github.com/wolfee-watcher/pkg/httputil => ../pkg/httputil
