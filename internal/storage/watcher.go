package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	storagev1alpha1 "github.com/kubewarden/sbomscanner/api/storage/v1alpha1"
	"github.com/kubewarden/sbomscanner/internal/telemetry"
)

// event is the payload sent via NATS for watch events.
type event struct {
	EventType watch.EventType      `json:"eventType"`
	Object    runtime.RawExtension `json:"object"`
}

// Watcher is a manager.Runnable that requires a synchronous Setup phase before Start.
// Setup must return nil before Start is invoked; Start then blocks until the context is cancelled.
type Watcher interface {
	manager.Runnable
	Setup(ctx context.Context) error
}

// natsWatcher subscribes to NATS watch events and broadcasts them locally.
type natsWatcher struct {
	nc               *nats.Conn
	subject          string
	resource         string
	watchBroadcaster *watch.Broadcaster
	instrumentation  *Instrumentation
	logger           *slog.Logger
	store            *store
	sub              *nats.Subscription
}

func newNatsWatcher(nc *nats.Conn,
	resource string,
	watchBroadcaster *watch.Broadcaster,
	store *store,
	instrumentation *Instrumentation,
	logger *slog.Logger,
) *natsWatcher {
	subject := fmt.Sprintf("watch.%s", resource)

	return &natsWatcher{
		nc:               nc,
		resource:         resource,
		subject:          subject,
		watchBroadcaster: watchBroadcaster,
		store:            store,
		instrumentation:  instrumentation,
		logger:           logger.With("component", "nats-watcher", "subject", subject),
	}
}

// Setup subscribes to the NATS subject and flushes so the server has acknowledged the subscription before returning.
// Callers can rely on the watcher being ready to receive events once Setup returns nil.
// Start must be called afterwards to drive the shutdown lifecycle.
func (w *natsWatcher) Setup(ctx context.Context) error {
	sub, err := w.nc.Subscribe(w.subject, func(msg *nats.Msg) {
		if err := w.handleMessage(ctx, msg); err != nil {
			w.logger.ErrorContext(ctx, "Failed to handle NATS message",
				"error", err,
				"subject", msg.Subject,
			)
		}
	})
	if err != nil {
		return fmt.Errorf("failed to subscribe to NATS subject %s: %w", w.subject, err)
	}

	// Flush to ensure the server has processed the SUB before we signal readiness.
	// Without this, messages published immediately after Setup returns could be
	// routed before the subscription is active on the server side.
	if err := w.nc.Flush(); err != nil {
		if err := sub.Unsubscribe(); err != nil {
			w.logger.ErrorContext(ctx, "Failed to unsubscribe after flush error", "error", err)
		}
		return fmt.Errorf("failed to flush NATS subscription for %s: %w", w.subject, err)
	}

	w.sub = sub
	return nil
}

// Start blocks until ctx is cancelled, then unsubscribes from NATS and shuts down the broadcaster.
// Setup must be called and have returned nil before Start.
func (w *natsWatcher) Start(ctx context.Context) error {
	w.logger.InfoContext(ctx, "Watch broadcaster started", "subject", w.subject)

	<-ctx.Done()

	w.logger.InfoContext(ctx, "Shutting down watcher", "subject", w.subject)
	w.watchBroadcaster.Shutdown()
	if err := w.sub.Unsubscribe(); err != nil {
		w.logger.ErrorContext(ctx, "Failed to unsubscribe from NATS", "error", err)
	}

	if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("context error while shutting down watcher: %w", err)
	}

	return nil
}

// handleMessage runs one consumed watch event in a consumer span.
// The span joins the trace of the write that published the event.
func (w *natsWatcher) handleMessage(ctx context.Context, msg *nats.Msg) error {
	ctx = telemetry.ExtractNATS(ctx, msg.Header)
	ctx, span := w.instrumentation.tracer.Start(ctx, "NatsWatcher.HandleMessage",
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.String("messaging.system", "nats"),
			attribute.String("messaging.destination.name", w.subject),
		),
	)
	defer span.End()

	eventType, err := w.processMessage(ctx, msg)
	if eventType != "" {
		span.SetAttributes(attribute.String("event.type", strings.ToLower(string(eventType))))
		w.instrumentation.recordWatchEvent(ctx, w.resource, eventType)
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

// processMessage decodes a NATS message and broadcasts it locally.
// It returns the event type as soon as it is known, even on failure.
func (w *natsWatcher) processMessage(ctx context.Context, msg *nats.Msg) (watch.EventType, error) {
	var payload event
	if err := json.Unmarshal(msg.Data, &payload); err != nil {
		return "", fmt.Errorf("failed to unmarshal payload: %w", err)
	}

	obj := w.store.newFunc()
	if err := json.Unmarshal(payload.Object.Raw, obj); err != nil {
		return payload.EventType, fmt.Errorf("failed to decode object: %w", err)
	}

	// For deleted events broadcast the payload directly since the store no longer has it.
	// Otherwise rehydrate fields stripped by the publish-side transform (e.g. SBOM.SPDX) from the store's current state.
	if payload.EventType != watch.Deleted {
		rehydrated, err := w.rehydrate(ctx, obj)
		if err != nil {
			return payload.EventType, err
		}
		obj = rehydrated
	}

	if err := w.store.broadcaster.broadcastLocal(payload.EventType, obj); err != nil {
		return payload.EventType, err
	}

	w.logger.DebugContext(ctx, "Broadcasted watch event",
		"type", payload.EventType,
		"obj", payload.Object,
	)
	return payload.EventType, nil
}

// rehydrate returns the stored object matching the payload, or the payload itself when the store does not hold a matching object.
// Falling back to the payload (rather than dropping the event) keeps downstream watchers like the GC dependency graph builder consistent. The following DELETED event reconciles client state.
func (w *natsWatcher) rehydrate(ctx context.Context, payloadObj runtime.Object) (runtime.Object, error) {
	payloadAccessor, err := meta.Accessor(payloadObj)
	if err != nil {
		return nil, fmt.Errorf("failed to get meta accessor: %w", err)
	}
	var key string
	if w.store.clusterScoped {
		key = fmt.Sprintf("%s/%s/%s", storagev1alpha1.GroupName, w.resource, payloadAccessor.GetName())
	} else {
		key = fmt.Sprintf("%s/%s/%s/%s", storagev1alpha1.GroupName, w.resource, payloadAccessor.GetNamespace(), payloadAccessor.GetName())
	}

	fetched := w.store.newFunc()
	if err := w.store.Get(ctx, key, storage.GetOptions{}, fetched); err != nil {
		if !storage.IsNotFound(err) {
			return nil, fmt.Errorf("failed to get object from store while handling message: %w", err)
		}
		w.logger.DebugContext(ctx, "Object not found in store while handling message; broadcasting payload",
			"key", key,
		)
		return payloadObj, nil
	}

	fetchedAccessor, err := meta.Accessor(fetched)
	if err != nil {
		return nil, fmt.Errorf("failed to get meta accessor for fetched object: %w", err)
	}
	if fetchedAccessor.GetUID() != payloadAccessor.GetUID() {
		// Same namespace/name, different object: it was deleted and recreated before we got here.
		w.logger.DebugContext(ctx, "Stored object UID does not match payload; broadcasting payload",
			"key", key,
			"payloadUID", payloadAccessor.GetUID(),
			"storedUID", fetchedAccessor.GetUID(),
		)
		return payloadObj, nil
	}

	return fetched, nil
}

// natsBroadcaster broadcasts watch events using NATS.
type natsBroadcaster struct {
	nc               *nats.Conn
	subject          string
	watchBroadcaster *watch.Broadcaster
	instrumentation  *Instrumentation
	logger           *slog.Logger
	transform        cache.TransformFunc
	// mu serializes the local broadcast with the replay and registration of a new watcher.
	// No event is broadcast locally between a watcher's replay snapshot and its registration.
	mu sync.RWMutex
}

func newNatsBroadcaster(nc *nats.Conn,
	resource string,
	watchBroadcaster *watch.Broadcaster,
	transform cache.TransformFunc,
	instrumentation *Instrumentation,
	logger *slog.Logger,
) *natsBroadcaster {
	subject := fmt.Sprintf("watch.%s", resource)

	return &natsBroadcaster{
		nc:               nc,
		subject:          subject,
		watchBroadcaster: watchBroadcaster,
		transform:        transform,
		instrumentation:  instrumentation,
		logger:           logger.With("component", "nats-broadcaster", "subject", subject),
	}
}

// Watch returns a watch.Interface that receives events from this broadcaster.
func (b *natsBroadcaster) Watch() (watch.Interface, error) {
	watch, err := b.watchBroadcaster.Watch()
	if err != nil {
		return nil, fmt.Errorf("failed to add new watcher: %w", err)
	}

	return watch, nil
}

// WatchWithPrefix returns a watch.Interface that receives a prefix of events.
func (b *natsBroadcaster) WatchWithPrefix(events []watch.Event) (watch.Interface, error) {
	watch, err := b.watchBroadcaster.WatchWithPrefix(events)
	if err != nil {
		return nil, fmt.Errorf("failed to add new watcher with prefix: %w", err)
	}

	return watch, nil
}

// WatchWithReplay registers a watcher that first receives the events returned by replay.
// It holds mu for writing across both steps, so no local broadcast falls between the replay snapshot and the registration.
func (b *natsBroadcaster) WatchWithReplay(replay func() ([]watch.Event, error)) (watch.Interface, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	events, err := replay()
	if err != nil {
		return nil, err
	}

	return b.WatchWithPrefix(events)
}

// broadcastLocal delivers one event to the watchers of this replica.
// It holds mu for reading, so it waits for a registration in progress to finish.
func (b *natsBroadcaster) broadcastLocal(eventType watch.EventType, obj runtime.Object) error {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if err := b.watchBroadcaster.Action(eventType, obj); err != nil {
		return fmt.Errorf("failed to broadcast action: %w", err)
	}

	return nil
}

// Action publishes an event to NATS so every storage replica rebroadcasts it locally.
// The message headers carry the trace context of the write that produced the event.
func (b *natsBroadcaster) Action(ctx context.Context, eventType watch.EventType, obj runtime.Object) error {
	ctx, span := b.instrumentation.startPublishSpan(ctx, b.subject, eventType)
	defer span.End()

	err := b.publish(ctx, eventType, obj)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

// publish transforms, marshals, and publishes one watch event to NATS.
func (b *natsBroadcaster) publish(ctx context.Context, eventType watch.EventType, obj runtime.Object) error {
	t, err := b.transform(obj.DeepCopyObject())
	if err != nil {
		return fmt.Errorf("failed to transform object: %w", err)
	}
	transformedObj, ok := t.(runtime.Object)
	if !ok {
		return fmt.Errorf("transformed object is not a runtime.Object: %T", t)
	}

	objectBytes, err := json.Marshal(transformedObj)
	if err != nil {
		return fmt.Errorf("failed to marshal object: %w", err)
	}

	payload := event{
		EventType: eventType,
		Object:    runtime.RawExtension{Raw: objectBytes},
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	msg := &nats.Msg{
		Subject: b.subject,
		Data:    payloadBytes,
	}
	telemetry.InjectNATS(ctx, msg)
	if err := b.nc.PublishMsg(msg); err != nil {
		return fmt.Errorf("publish to NATS: %w", err)
	}

	b.logger.DebugContext(ctx, "Published watch event to NATS", "eventType", eventType, "object", transformedObj)

	return nil
}
