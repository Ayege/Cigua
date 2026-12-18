package guardrails

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

// Serve answers Detect and health checks until its context ends, then stops
// as its drain says (the drain itself is tested in sdk/go/pluginserve).
func TestServeServesTheDetectorUntilItsContextEnds(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	toxic := stub{"openai", []string{idToxic}, func(context.Context, Input) ([]*pluginv1.Detection, error) {
		return []*pluginv1.Detection{det("openai", idToxic, 0.8, "violence")}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- Serve(ctx, lis, (&logs{}).server(toxic), pluginserve.Drain{Grace: time.Second}) }()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if resp, err := pluginv1.NewDetectorClient(conn).Detect(context.Background(), promptReq("text")); err != nil || len(resp.GetDetections()) != 1 {
		t.Fatalf("Detect: %v %v", resp, err)
	}
	if st, err := healthpb.NewHealthClient(conn).Check(context.Background(), &healthpb.HealthCheckRequest{}); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("health: %v %v", st, err)
	}
	cancel()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop when its context ended")
	}
}
