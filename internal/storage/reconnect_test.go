package storage

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"

	storagev1alpha1 "github.com/kubewarden/sbomscanner/api/storage/v1alpha1"
	"github.com/kubewarden/sbomscanner/internal/cmdutil"
	"github.com/kubewarden/sbomscanner/internal/messaging"
)

type reconnectHandler chan string

func (h reconnectHandler) Handle(_ context.Context, msg messaging.Message) error {
	h <- string(msg.Data())
	return nil
}

func TestNATSReconnect(t *testing.T) {
	dir := t.TempDir()
	start := func(port int) *server.Server {
		t.Helper()
		srv, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: port, JetStream: true, StoreDir: dir})
		require.NoError(t, err)
		srv.Start()
		t.Cleanup(srv.Shutdown)
		require.True(t, srv.ReadyForConnections(5*time.Second))
		return srv
	}
	srv := start(-1)
	addr, ok := srv.Addr().(*net.TCPAddr)
	require.True(t, ok)
	pastDefaultLimit := make(chan struct{})
	nc, err := cmdutil.ConnectNATS(srv.ClientURL(), nats.CustomReconnectDelay(func(attempt int) time.Duration {
		if attempt == nats.DefaultMaxReconnect+1 {
			close(pastDefaultLimit)
		}
		return 5 * time.Millisecond
	}))
	require.NoError(t, err)
	defer nc.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logger := slog.Default()
	pub, err := messaging.NewNatsPublisher(ctx, nc, logger)
	require.NoError(t, err)
	const subject = "sbomscanner.test"
	received := make(reconnectHandler, 2)
	sub, err := messaging.NewNatsSubscriber(ctx, nc, "test", messaging.HandlerRegistry{subject: received}, nil, nil, logger)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- sub.Run(ctx) }()
	defer func() {
		cancel()
		require.NoError(t, <-done)
	}()
	checkDelivery := func(id string) {
		t.Helper()
		require.NoError(t, pub.Publish(ctx, subject, id, []byte(id)))
		select {
		case got := <-received:
			require.Equal(t, id, got)
		case <-time.After(5 * time.Second):
			t.Fatal("no JetStream delivery", id)
		}
	}
	checkDelivery("before")

	broadcaster := watch.NewBroadcaster(1, watch.WaitIfChannelFull)
	events, err := broadcaster.Watch()
	require.NoError(t, err)
	defer events.Stop()
	imageStore := &store{newFunc: func() runtime.Object { return &storagev1alpha1.Image{} }}
	w := newNatsWatcher(nc, "images", broadcaster, imageStore, noopInstrumentation(t), logger)
	require.NoError(t, w.Setup(ctx))
	watcherDone := make(chan error, 1)
	go func() { watcherDone <- w.Start(ctx) }()
	defer func() {
		cancel()
		require.NoError(t, <-watcherDone)
	}()

	srv.Shutdown()
	srv.WaitForShutdown()
	select {
	case <-pastDefaultLimit:
	case <-time.After(5 * time.Second):
		t.Fatalf("did not retry past the default limit: %s", nc.Status())
	}
	start(addr.Port)
	require.Eventually(t, nc.IsConnected, 5*time.Second, 10*time.Millisecond)
	checkDelivery("after")
	expired := mustReadEvents(t, events, 1)[0]
	require.Equal(t, watch.Error, expired.Type)
	require.True(t, apierrors.IsResourceExpired(apierrors.FromObject(expired.Object)))
	events.Stop()

	fresh, err := broadcaster.Watch()
	require.NoError(t, err)
	defer fresh.Stop()
	require.NoError(t, nc.Publish(w.subject, []byte(`{"eventType":"DELETED","object":{"metadata":{"name":"image"}}}`)))
	require.Equal(t, watch.Deleted, mustReadEvents(t, fresh, 1)[0].Type)
}
