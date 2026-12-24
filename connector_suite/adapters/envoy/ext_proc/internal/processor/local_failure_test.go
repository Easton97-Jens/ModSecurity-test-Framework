//go:build libmodsecurity

package processor

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/types/known/structpb"
)

// TestCommonRuntimeLifecycleFailureStaysLocal requires that an incomplete
// request lifecycle ends one stream and never the service.
func TestCommonRuntimeLifecycleFailureStaysLocal(t *testing.T) {
	for _, limitAction := range []string{"Reject", "ProcessPartial"} {
		for name, messages := range map[string][]*extprocv3.ProcessingRequest{
			"no request body":         {responseHeaders(true)},
			"incomplete request body": {requestBody(make([]byte, 500), false), responseHeaders(true)},
			"incomplete body, full response": {requestBody(make([]byte, 500), false),
				responseHeaders(false), responseBody([]byte("reply"), true)},
			"rejected body chunk": {requestBody(make([]byte, 1025), false), responseHeaders(true)},
			"body over the limit": {requestBody(make([]byte, 1000), false), responseHeaders(true)},
		} {
			t.Run(limitAction+"/"+name, func(t *testing.T) {
				service := newLocalFailureService(t, limitAction)
				_, _ = processLocalFailureStream(service, append([]*extprocv3.ProcessingRequest{requestHeaders(false)}, messages...))
				requireServiceUsable(t, service)
			})
		}
	}
}

// TestCommonRuntimeHeaderLimitStaysLocal requires that a header limit of the
// adapter rejects one stream and never ends the service.
func TestCommonRuntimeHeaderLimitStaysLocal(t *testing.T) {
	config := testConfig(LateActionSafe)
	for _, response := range []bool{false, true} {
		for name, shape := range map[string]struct{ count, size int }{
			"count":       {config.MaxHeaderCount, 1},
			"value bytes": {1, config.MaxHeaderValueBytes + 1},
			"total bytes": {4, config.MaxTotalHeaderBytes / 4},
		} {
			t.Run(fmt.Sprintf("response=%t/%s", response, name), func(t *testing.T) {
				service := newLocalFailureService(t, "Reject")
				stream, err := processLocalFailureStream(service, messagesWithFillerHeaders(response, shape.count, shape.size))
				// The adapter answers with an immediate response or a gRPC error.
				if err == nil && (len(stream.sent) == 0 || stream.sent[len(stream.sent)-1].GetImmediateResponse() == nil) {
					t.Fatal("the header limit did not reject the stream")
				}
				requireServiceUsable(t, service)
			})
		}
	}
}

// messagesWithFillerHeaders returns a request without a body and its response.
// One of them carries count additional headers with values of size bytes.
func messagesWithFillerHeaders(response bool, count, size int) []*extprocv3.ProcessingRequest {
	request, reply := requestHeaders(true), responseHeaders(true)
	target := request.GetRequestHeaders()
	if response {
		target = reply.GetResponseHeaders()
	}
	for index := range count {
		target.Headers.Headers = append(target.Headers.Headers, &corev3.HeaderValue{
			Key: fmt.Sprintf("x-filler-%d", index), Value: strings.Repeat("a", size)})
	}
	return []*extprocv3.ProcessingRequest{request, reply}
}

func newLocalFailureService(t *testing.T, limitAction string) *Service {
	t.Helper()
	engine, _ := newCommonRuntimeEngineForTest(t, 800, limitAction, 1048576, "Reject")
	service, err := NewService(testConfig(LateActionSafe), engine)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func processLocalFailureStream(service *Service, messages []*extprocv3.ProcessingRequest) (*fakeProcessStream, error) {
	attributes, attributeErr := structpb.NewStruct(map[string]any{
		"request.protocol": "HTTP/1.1", "source.address": "127.0.0.1:49152", "source.port": 49152,
		"destination.address": "127.0.0.1:18080", "destination.port": 18080})
	if attributeErr != nil {
		return nil, attributeErr
	}
	messages[0].Attributes = map[string]*structpb.Struct{"envoy.filters.http.ext_proc": attributes}
	stream := &fakeProcessStream{contextFactory: testStreamContext(context.Background())}
	for _, message := range messages {
		stream.receive = append(stream.receive, receiveResult{request: message})
	}
	return stream, service.Process(stream)
}

// requireServiceUsable checks that no fatal error was published and that the
// same service still completes an ordinary transaction.
func requireServiceUsable(t *testing.T, service *Service) {
	t.Helper()
	select {
	case err := <-service.FatalErrors():
		t.Fatalf("one stream ended the service: %v", err)
	default:
	}
	stream, err := processLocalFailureStream(service, []*extprocv3.ProcessingRequest{
		requestHeaders(false), requestBody([]byte("request"), true), responseHeaders(false), responseBody([]byte("reply"), true)})
	if err != nil {
		t.Fatalf("a later complete transaction failed: %v", err)
	}
	if len(stream.sent) != 4 {
		t.Fatalf("a later complete transaction got %d replies, want 4", len(stream.sent))
	}
}
