package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/provider/yamlprovider"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/otelcol"

	"infra-agent/internal/config"
)

// The sole provider takes a constant inline document. There are deliberately
// no file, env or remote providers; no credentials appear in Collector config.
const base = `
processors:
  memory_limiter: {check_interval: 1s, limit_mib: 48, spike_limit_mib: 12}
exporters:
  infra: {}
receivers:
`
const hostReceiver = `  host_metrics:
    collection_interval: 60s
    scrapers: {cpu: {}, memory: {metrics: {system.memory.utilization: {enabled: true}}}}
`
const traceReceiver = `  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
        auth: {authenticator: infraauth}
        max_request_body_size: 262144
        compression_algorithms: [""]
        read_header_timeout: 2s
        read_timeout: 5s
        write_timeout: 5s
        idle_timeout: 15s
extensions:
  infraauth: {}
`
const service = `service:
  telemetry:
    logs: {level: error, output_paths: [/dev/null], error_output_paths: [/dev/null]}
    metrics: {level: none, readers: []}
`

func render(cfg *config.RuntimeConfig) string {
	diag := cfg.Settings.Diagnostics
	doc := base
	if diag.HostMetrics {
		doc += hostReceiver
	}
	if diag.Traces.Enabled {
		doc += traceReceiver
	}
	doc += service
	if diag.Traces.Enabled {
		doc += "  extensions: [infraauth]\n"
	}
	doc += "  pipelines:\n"
	if diag.HostMetrics {
		doc += "    metrics: {receivers: [host_metrics], processors: [memory_limiter], exporters: [infra]}\n"
	}
	if diag.Traces.Enabled {
		doc += `    traces: {receivers: [otlp], processors: [memory_limiter], exporters: [infra]}
    logs: {receivers: [otlp], processors: [memory_limiter], exporters: [infra]}
`
	}
	return doc
}

func newCollector(cfg *config.RuntimeConfig, in *intake) (*otelcol.Collector, error) {
	if !cfg.Settings.Diagnostics.HostMetrics && !cfg.Settings.Diagnostics.Traces.Enabled {
		return nil, nil
	}
	set, err := collectorSettings(cfg, in)
	if err != nil {
		return nil, err
	}
	return otelcol.NewCollector(set)
}

// collectorSettings is the complete fixed Collector configuration and registry.
func collectorSettings(cfg *config.RuntimeConfig, in *intake) (otelcol.CollectorSettings, error) {
	in.service = cfg.Service
	factories, err := components()
	if err != nil {
		return otelcol.CollectorSettings{}, err
	}
	// An in-house terminal consumer rebuilds records from a positive allowlist
	// before the recording/sampling fan-out. The raw batch cannot reach disk,
	// the outbound queue, or the upstream OTLP exporter.
	empty := func() component.Config { return &struct{}{} }
	dev := component.StabilityLevelDevelopment
	sink := component.MustNewType("infra")
	factories.Exporters[sink] = exporter.NewFactory(sink, empty,
		exporter.WithTraces(func(context.Context, exporter.Settings, component.Config) (exporter.Traces, error) { return in, nil }, dev),
		exporter.WithLogs(func(context.Context, exporter.Settings, component.Config) (exporter.Logs, error) { return in, nil }, dev),
		exporter.WithMetrics(func(context.Context, exporter.Settings, component.Config) (exporter.Metrics, error) { return in, nil }, dev))
	auth := component.MustNewType("infraauth")
	factories.Extensions[auth] = extension.NewFactory(auth, empty, func(context.Context, extension.Settings, component.Config) (extension.Extension, error) {
		return &authenticator{token: cfg.ReceiverToken}, nil
	}, dev)
	return otelcol.CollectorSettings{
		BuildInfo: component.BuildInfo{Command: "infra-agent", Version: version},
		Factories: func() (otelcol.Factories, error) { return factories, nil },
		ConfigProviderSettings: otelcol.ConfigProviderSettings{ResolverSettings: confmap.ResolverSettings{
			URIs: []string{"yaml:" + render(cfg)}, ProviderFactories: []confmap.ProviderFactory{yamlprovider.NewFactory()},
		}}, DisableGracefulShutdown: true, SkipSettingGRPCLogger: true,
	}, nil
}

type authenticator struct {
	component.StartFunc
	component.ShutdownFunc
	token string
}

func (a authenticator) Authenticate(ctx context.Context, headers map[string][]string) (context.Context, error) {
	var credentials []string
	for k, v := range headers {
		if strings.EqualFold(k, "Authorization") {
			credentials = append(credentials, v...)
		}
	}
	if a.token == "" || len(credentials) != 1 || subtle.ConstantTimeCompare([]byte(credentials[0]), []byte("Bearer "+a.token)) != 1 {
		return ctx, errors.New("unauthorized")
	}
	return ctx, nil
}
