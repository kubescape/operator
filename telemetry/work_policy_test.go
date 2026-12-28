package telemetry

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/noop"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestKindClassifications(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{"scan", "scan", "image_scan"},
		{"scanContainerProfile", "scanContainerProfile", "image_scan"},
		{"kubescapeScan", "kubescapeScan", "posture_scan"},
		{"runKubescapeJob", "runKubescapeJob", "posture_scan"},
		{"scanRegistry", "scanRegistry", "registry_scan"},
		{"scanRegistryV2", "scanRegistryV2", "registry_scan"},
		{"setKubescapeCronJob", "setKubescapeCronJob", "schedule"},
		{"updateKubescapeCronJob", "updateKubescapeCronJob", "schedule"},
		{"deleteKubescapeCronJob", "deleteKubescapeCronJob", "schedule"},
		{"setVulnScanCronJob", "setVulnScanCronJob", "schedule"},
		{"updateVulnScanCronJob", "updateVulnScanCronJob", "schedule"},
		{"deleteVulnScanCronJob", "deleteVulnScanCronJob", "schedule"},
		{"operatorAction", "operatorAction", "remediation"},
		{"empty", "", "other"},
		{"case sensitive", "Scan", "other"},
		{"untrusted value", "untrusted /secret?key=value", "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Kind(tt.command))
		})
	}
}

func TestAdmissionNormalizesOutcomesAndRecordsDurations(t *testing.T) {
	ctx := context.Background()
	reader := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(reader))
	otel.SetMeterProvider(mp)
	defer func() {
		_ = mp.Shutdown(ctx)
		resetProviders()
	}()

	validOutcomes := []string{"queued", "dropped", "self", "unmatched_kind", "empty", "evaluated", "error"}
	for _, outcome := range validOutcomes {
		Admission(ctx, outcome, 100*time.Millisecond)
	}
	Admission(ctx, "attacker controlled", time.Second)

	var data metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &data))

	counts := map[string]int64{}
	durationCounts := map[string]uint64{}
	durationSums := map[string]float64{}
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			switch m.Name {
			case "operator.admission.events":
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range sum.DataPoints {
					outcome, ok := p.Attributes.Value(attribute.Key("outcome"))
					require.True(t, ok)
					counts[outcome.AsString()] += p.Value
				}
			case "operator.admission.duration":
				hist, ok := m.Data.(metricdata.Histogram[float64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range hist.DataPoints {
					outcome, ok := p.Attributes.Value(attribute.Key("outcome"))
					require.True(t, ok)
					durationCounts[outcome.AsString()] += p.Count
					durationSums[outcome.AsString()] += p.Sum
				}
			}
		}
	}

	assert.Equal(t, map[string]int64{
		"queued":         1,
		"dropped":        1,
		"self":           1,
		"unmatched_kind": 1,
		"empty":          1,
		"evaluated":      1,
		"error":          2,
	}, counts)
	assert.Equal(t, map[string]uint64{"evaluated": 1, "error": 2}, durationCounts)
	assert.InDelta(t, 0.1, durationSums["evaluated"], 1e-9)
	assert.InDelta(t, 1.1, durationSums["error"], 1e-9)
}

func TestObserveAdmissionReportsQueueGauge(t *testing.T) {
	ctx := context.Background()
	reader := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(reader))
	otel.SetMeterProvider(mp)
	defer func() {
		_ = mp.Shutdown(ctx)
		resetProviders()
	}()

	size, capacity := 3, 10
	registration, err := ObserveAdmission(func() int { return size }, func() int { return capacity })
	require.NoError(t, err)
	defer func() { _ = registration.Unregister() }()

	collectQueue := func() map[string]int64 {
		var data metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(ctx, &data))
		out := map[string]int64{}
		for _, scope := range data.ScopeMetrics {
			for _, m := range scope.Metrics {
				if m.Name != "operator.admission.queue" {
					continue
				}
				gauge, ok := m.Data.(metricdata.Gauge[int64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range gauge.DataPoints {
					state, ok := p.Attributes.Value(attribute.Key("state"))
					require.True(t, ok)
					out[state.AsString()] = p.Value
				}
			}
		}
		return out
	}

	assert.Equal(t, map[string]int64{"queued": 3, "capacity": 10}, collectQueue())
	size, capacity = 0, 8
	assert.Equal(t, map[string]int64{"queued": 0, "capacity": 8}, collectQueue())
}

func TestObservePoolReportsState(t *testing.T) {
	ctx := context.Background()
	reader := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(reader))
	otel.SetMeterProvider(mp)
	defer func() {
		_ = mp.Shutdown(ctx)
		resetProviders()
	}()

	running, waiting, capacity := 2, 1, 8
	registration, err := ObservePool(
		func() int { return running },
		func() int { return waiting },
		func() int { return capacity },
	)
	require.NoError(t, err)
	defer func() { _ = registration.Unregister() }()

	var data metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &data))

	poolStates := map[string]int64{}
	runtimeMetrics := map[string]int64{}
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			switch m.Name {
			case "operator.worker_pool":
				gauge, ok := m.Data.(metricdata.Gauge[int64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range gauge.DataPoints {
					state, ok := p.Attributes.Value(attribute.Key("state"))
					require.True(t, ok)
					poolStates[state.AsString()] = p.Value
				}
			case "operator.runtime.heap", "operator.runtime.goroutines":
				gauge, ok := m.Data.(metricdata.Gauge[int64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				require.Len(t, gauge.DataPoints, 1)
				runtimeMetrics[m.Name] = gauge.DataPoints[0].Value
			}
		}
	}

	assert.Equal(t, map[string]int64{"running": 2, "waiting": 1, "capacity": 8}, poolStates)
	assert.Greater(t, runtimeMetrics["operator.runtime.heap"], int64(0))
	assert.Greater(t, runtimeMetrics["operator.runtime.goroutines"], int64(0))
}

func TestReconcileErrorOutcome(t *testing.T) {
	ctx := context.Background()
	reader := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(reader))
	otel.SetMeterProvider(mp)
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	otel.SetTracerProvider(tp)
	controlGate = fixedGate{}
	defer func() {
		_ = mp.Shutdown(ctx)
		_ = tp.Shutdown(ctx)
		resetProviders()
		controlGate = fixedGate{}
	}()

	_, end := Reconcile(ctx)
	end(errors.New("autoscaler failed"))

	var data metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &data))
	cycleOutcomes := map[string]int64{}
	durationOutcomes := map[string]uint64{}
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			switch m.Name {
			case "operator.autoscaler.cycles":
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range sum.DataPoints {
					outcome, ok := p.Attributes.Value(attribute.Key("outcome"))
					require.True(t, ok)
					cycleOutcomes[outcome.AsString()] += p.Value
				}
			case "operator.autoscaler.duration":
				hist, ok := m.Data.(metricdata.Histogram[float64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range hist.DataPoints {
					outcome, ok := p.Attributes.Value(attribute.Key("outcome"))
					require.True(t, ok)
					durationOutcomes[outcome.AsString()] += p.Count
				}
			}
		}
	}

	assert.Equal(t, map[string]int64{"error": 1}, cycleOutcomes)
	assert.Equal(t, map[string]uint64{"error": 1}, durationOutcomes)

	spans := exporter.GetSpans()
	require.Len(t, spans, 1)
	assert.Equal(t, "operator.autoscaler.reconcile", spans[0].Name)
	assert.Equal(t, codes.Error, spans[0].Status.Code)
	assert.Equal(t, "operation failed", spans[0].Status.Description)
}

type recordingLogLogger struct {
	otellog.Logger
	enabled bool
	records []otellog.Record
}

func (l *recordingLogLogger) Enabled(context.Context, otellog.EnabledParameters) bool {
	return l.enabled
}

func (l *recordingLogLogger) Emit(_ context.Context, r otellog.Record) {
	l.records = append(l.records, r.Clone())
}

type recordingLogProvider struct {
	otellog.LoggerProvider
	logger otellog.Logger
}

func (p *recordingLogProvider) Logger(string, ...otellog.LoggerOption) otellog.Logger {
	return p.logger
}

func logRecordAttributes(r otellog.Record) map[string]string {
	attrs := map[string]string{}
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		attrs[string(kv.Key)] = kv.Value.AsString()
		return true
	})
	return attrs
}

func TestSafeLogsAndFilteredLogPolicy(t *testing.T) {
	ctx := context.Background()
	reader := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(reader))
	otel.SetMeterProvider(mp)
	defer func() {
		_ = mp.Shutdown(ctx)
		resetProviders()
		logGate = fixedGate{}
	}()
	logGate = fixedGate{}

	base := &recordingLogLogger{
		Logger:  noop.NewLoggerProvider().Logger("recording"),
		enabled: true,
	}
	provider := &recordingLogProvider{LoggerProvider: noop.NewLoggerProvider(), logger: base}
	logs := safeLogs{LoggerProvider: provider}

	t.Run("non-operator scope is dropped", func(t *testing.T) {
		base.records = nil
		r := otellog.Record{}
		r.SetSeverity(otellog.SeverityError)
		r.SetBody(attribute.StringValue("operator work failed"))
		logs.Logger("other").Emit(ctx, r)
		assert.Empty(t, base.records)
	})

	t.Run("enabled requires warn or higher", func(t *testing.T) {
		base.enabled = true
		filtered := logs.Logger(Scope)
		assert.False(t, filtered.Enabled(ctx, otellog.EnabledParameters{Severity: otellog.SeverityInfo}))
		assert.True(t, filtered.Enabled(ctx, otellog.EnabledParameters{Severity: otellog.SeverityWarn}))
		assert.True(t, filtered.Enabled(ctx, otellog.EnabledParameters{Severity: otellog.SeverityError}))

		base.enabled = false
		assert.False(t, filtered.Enabled(ctx, otellog.EnabledParameters{Severity: otellog.SeverityError}))
		base.enabled = true
	})

	t.Run("unsafe records are dropped", func(t *testing.T) {
		logGate = fixedGate{}
		base.records = nil
		filtered := logs.Logger(Scope)

		info := otellog.Record{}
		info.SetSeverity(otellog.SeverityInfo)
		info.SetBody(attribute.StringValue("operator work failed"))
		filtered.Emit(ctx, info)

		wrongBody := otellog.Record{}
		wrongBody.SetSeverity(otellog.SeverityError)
		wrongBody.SetBody(attribute.StringValue("credential secret"))
		filtered.Emit(ctx, wrongBody)

		assert.Empty(t, base.records)
	})

	t.Run("safe record is sanitized and rate limited", func(t *testing.T) {
		logGate = fixedGate{}
		base.records = nil
		filtered := logs.Logger(Scope)
		ts := time.Now().Add(-time.Second)

		record := otellog.Record{}
		record.SetTimestamp(ts)
		record.SetSeverity(otellog.SeverityError)
		record.SetBody(attribute.StringValue("operator work failed"))
		record.AddAttributes(
			attribute.String("kind", "image_scan"),
			attribute.String("outcome", "success"),
			attribute.String("secret", "do-not-export"),
		)
		filtered.Emit(ctx, record)
		filtered.Emit(ctx, record)

		require.Len(t, base.records, 1, "second record within a minute must be rate limited")
		got := base.records[0]
		assert.True(t, got.Timestamp().Equal(ts), "timestamp must be preserved")
		assert.Equal(t, otellog.SeverityError, got.Severity())
		assert.Equal(t, "operator work failed", got.Body().AsString())
		assert.Equal(t, map[string]string{"kind": "image_scan", "outcome": "error"}, logRecordAttributes(got))

		var data metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(ctx, &data))
		suppressed := false
		for _, scope := range data.ScopeMetrics {
			for _, m := range scope.Metrics {
				if m.Name != "operator.telemetry.suppressed" {
					continue
				}
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok, "unexpected aggregation for %s", m.Name)
				for _, p := range sum.DataPoints {
					signal, _ := p.Attributes.Value(attribute.Key("signal"))
					if signal.AsString() == "logs" {
						assert.Equal(t, int64(1), p.Value)
						suppressed = true
					}
				}
			}
		}
		assert.True(t, suppressed, "rate-limited log must increment operator.telemetry.suppressed")
	})

	t.Run("unknown kind is normalized to other", func(t *testing.T) {
		logGate = fixedGate{}
		base.records = nil
		filtered := logs.Logger(Scope)

		record := otellog.Record{}
		record.SetSeverity(otellog.SeverityError)
		record.SetBody(attribute.StringValue("operator work failed"))
		record.AddAttributes(attribute.String("kind", "secret-kind"))
		filtered.Emit(ctx, record)

		require.Len(t, base.records, 1)
		assert.Equal(t, map[string]string{"kind": "other", "outcome": "error"}, logRecordAttributes(base.records[0]))
	})
}
