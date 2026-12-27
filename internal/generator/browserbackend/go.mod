module example.com/browser-test

go 1.26.12

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/felixge/httpsnoop v1.0.4
	github.com/go-jose/go-jose/v4 v4.1.6
	github.com/jackc/pgx/v5 v5.11.0
	go.opentelemetry.io/otel v1.47.0
	go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc v0.23.0
	go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc v1.47.0
	go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.47.0
	go.opentelemetry.io/otel/log v1.47.0
	go.opentelemetry.io/otel/metric v1.47.0
	go.opentelemetry.io/otel/sdk v1.47.0
	go.opentelemetry.io/otel/sdk/log v1.47.0
	go.opentelemetry.io/otel/sdk/metric v1.47.0
	go.opentelemetry.io/otel/trace v1.47.0
	go.opentelemetry.io/proto/otlp v1.11.0
	golang.org/x/net v0.64.0
	golang.org/x/sys v0.48.0
	golang.org/x/text v0.40.0
	google.golang.org/grpc v1.83.2
	google.golang.org/protobuf v1.36.12
)
require github.com/910-software-solutions/stego/registry/runtime v0.2.0
replace github.com/910-software-solutions/stego/registry/runtime => /home/user/stego/registry/runtime
