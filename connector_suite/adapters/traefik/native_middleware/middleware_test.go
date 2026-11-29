package native_middleware

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type headerCall struct {
	direction Direction
	end       bool
	count     int
}

type bodyCall struct {
	direction Direction
	end       bool
	length    int
}

type recordingTransaction struct {
	opens          int
	headerCalls    []headerCall
	headerValues   [][]Header
	bodyCalls      []bodyCall
	events         []string
	contexts       []context.Context
	closed         []Summary
	headerDecision func(Direction, []Header, bool) Decision
	bodyDecision   func(Direction, []byte, bool) Decision
	bodyError      func(Direction, []byte, bool) error
}

func (transaction *recordingTransaction) ProcessHeaders(value context.Context, direction Direction, headers []Header, end bool) (Decision, error) {
	transaction.contexts = append(transaction.contexts, value)
	transaction.headerCalls = append(transaction.headerCalls, headerCall{direction: direction, end: end, count: len(headers)})
	transaction.headerValues = append(transaction.headerValues, append([]Header(nil), headers...))
	transaction.events = append(transaction.events, string(direction)+"-headers")
	if transaction.headerDecision != nil {
		return transaction.headerDecision(direction, headers, end), nil
	}
	return allowDecision(), nil
}

func requestHeaderValues(transaction *recordingTransaction) []Header {
	for index, call := range transaction.headerCalls {
		if call.direction == DirectionRequest {
			return transaction.headerValues[index]
		}
	}
	return nil
}

func serveNoContentRequest(t *testing.T, request *http.Request) (*recordingTransaction, *httptest.ResponseRecorder) {
	t.Helper()
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	return transaction, response
}

func assertNoContentRequestForwardsHost(t *testing.T, request *http.Request, wantHost string) {
	t.Helper()
	transaction, response := serveNoContentRequest(t, request)
	if got, want := response.Code, http.StatusNoContent; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	var hosts []string
	for _, header := range requestHeaderValues(transaction) {
		if strings.EqualFold(header.Name, "Host") {
			hosts = append(hosts, header.Value)
		}
	}
	if got, want := hosts, []string{wantHost}; !reflect.DeepEqual(got, want) {
		t.Fatalf("forwarded Host values = %#v, want %#v", got, want)
	}
}

func serveRejectedRequest(t *testing.T, request *http.Request) *recordingTransaction {
	t.Helper()
	transaction := &recordingTransaction{}
	nextCalled := false
	middleware := newTestMiddleware(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}), transaction)
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if nextCalled {
		t.Fatal("next handler ran for rejected request")
	}
	if got, want := response.Code, http.StatusRequestHeaderFieldsTooLarge; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	return transaction
}

func metadataForRequest(t *testing.T, request *http.Request) []Metadata {
	t.Helper()
	transaction := &recordingTransaction{}
	engine := &recordingEngine{transaction: transaction}
	config := CreateConfig()
	config.EngineSocketPath = "/run/msconnector-test.sock"
	middleware, err := newWithEngine(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), config, "test", engine)
	if err != nil {
		t.Fatalf("newWithEngine() error = %v", err)
	}
	middleware.ServeHTTP(httptest.NewRecorder(), request)
	return engine.metadata
}

func TestMiddlewareForwardsRequestAuthorityAsHostHeader(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example:8443/resource", nil)
	if request.Header.Get("Host") != "" {
		t.Fatal("httptest request unexpectedly stored authority in Header")
	}

	assertNoContentRequestForwardsHost(t, request, "authority.example:8443")
}

func TestMiddlewareRejectsConflictingHostHeaderBeforeEngine(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
	request.Host = "authority.example"
	request.Header.Set("Host", "header.example")
	transaction := serveRejectedRequest(t, request)
	if got := transaction.opens; got != 0 {
		t.Fatalf("engine opens = %d, want 0", got)
	}
}

func TestMiddlewareRejectsInvalidHostHeaderBeforeEngine(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
	request.Host = "authority.example"
	request.Header.Set("Host", "authority.example\r\nInjected: yes")
	transaction := serveRejectedRequest(t, request)
	if got := transaction.opens; got != 0 {
		t.Fatalf("engine opens = %d, want 0", got)
	}
}

func TestMiddlewareAcceptsMatchingHostHeaderWithoutAuthorityDuplicate(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
	request.Host = "authority.example"
	request.Header.Set("Host", "authority.example")
	assertNoContentRequestForwardsHost(t, request, "authority.example")
}

func TestMiddlewareRejectsInvalidAuthorityBeforeEngineHeaders(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
	request.Host = "authority.example\r\nInjected: yes"
	transaction := serveRejectedRequest(t, request)
	if got := transaction.opens; got != 0 {
		t.Fatalf("engine opens = %d, want 0", got)
	}
}

func TestMiddlewareRejectsMissingAuthorityBeforeEngineOpen(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
	request.Host = ""
	transaction := serveRejectedRequest(t, request)
	if got := transaction.opens; got != 0 {
		t.Fatalf("engine opens = %d, want 0", got)
	}
}

func (transaction *recordingTransaction) ProcessBody(value context.Context, direction Direction, body []byte, end bool) (Decision, error) {
	transaction.contexts = append(transaction.contexts, value)
	transaction.bodyCalls = append(transaction.bodyCalls, bodyCall{direction: direction, end: end, length: len(body)})
	transaction.events = append(transaction.events, string(direction)+"-body")
	if transaction.bodyDecision != nil {
		return transaction.bodyDecision(direction, body, end), nil
	}
	if transaction.bodyError != nil {
		return allowDecision(), transaction.bodyError(direction, body, end)
	}
	return allowDecision(), nil
}

func (transaction *recordingTransaction) Close(value context.Context, summary Summary) {
	transaction.contexts = append(transaction.contexts, value)
	transaction.closed = append(transaction.closed, summary)
}

type recordingEngine struct {
	transaction Transaction
	metadata    []Metadata
}

func (engine *recordingEngine) Open(_ context.Context, metadata Metadata) (Transaction, error) {
	if transaction, ok := engine.transaction.(interface{ recordOpen() }); ok {
		transaction.recordOpen()
	}
	engine.metadata = append(engine.metadata, metadata)
	return engine.transaction, nil
}

func (transaction *recordingTransaction) recordOpen() {
	transaction.opens++
}

func TestMiddlewarePreservesRawAuthorityInMetadata(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://authority.example:8443/resource", nil)
	metadata := metadataForRequest(t, request)
	if got, want := len(metadata), 1; got != want {
		t.Fatalf("metadata records = %d, want %d", got, want)
	}
	value := metadata[0]
	if got, want := value.Hostname, "authority.example:8443"; got != want {
		t.Fatalf("metadata Hostname = %q, want raw authority %q", got, want)
	}
	if got, want := value.ServerAddress, "authority.example"; got != want {
		t.Fatalf("metadata ServerAddress = %q, want parsed host %q", got, want)
	}
	if got, want := value.ServerPort, 8443; got != want {
		t.Fatalf("metadata ServerPort = %d, want %d", got, want)
	}
}

func TestMiddlewarePreservesBracketedIPv6AuthorityInMetadata(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://[2001:db8::1]:8443/resource", nil)
	metadata := metadataForRequest(t, request)
	if got, want := len(metadata), 1; got != want {
		t.Fatalf("metadata records = %d, want %d", got, want)
	}
	value := metadata[0]
	if got, want := value.ServerAddress, "2001:db8::1"; got != want {
		t.Fatalf("metadata ServerAddress = %q, want parsed IPv6 address %q", got, want)
	}
	if got, want := value.ServerPort, 8443; got != want {
		t.Fatalf("metadata ServerPort = %d, want %d", got, want)
	}
}

func TestMiddlewareRejectsInvalidAuthorityPortBeforeEngineOpen(t *testing.T) {
	tests := []struct {
		name      string
		authority string
	}{
		{name: "non-numeric port", authority: "authority.example:not-a-port"},
		{name: "out-of-range port", authority: "authority.example:65536"},
		{name: "invalid IPv6 port", authority: "[2001:db8::1]:not-a-port"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
			request.Host = test.authority
			transaction := serveRejectedRequest(t, request)
			if got := transaction.opens; got != 0 {
				t.Fatalf("engine opens = %d, want 0", got)
			}
		})
	}
}

func TestMiddlewareForwardsMixedCaseHostMapKeyExactlyOnce(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
	request.Host = "authority.example"
	request.Header["hOsT"] = []string{"authority.example"}

	middleware.ServeHTTP(httptest.NewRecorder(), request)

	var hosts []Header
	for _, header := range requestHeaderValues(transaction) {
		if strings.EqualFold(header.Name, "Host") {
			hosts = append(hosts, header)
		}
	}
	if got, want := len(hosts), 1; got != want {
		t.Fatalf("forwarded Host headers = %d, want %d", got, want)
	}
	if got, want := hosts[0], (Header{Name: "hOsT", Value: "authority.example"}); got != want {
		t.Fatalf("forwarded mixed-case Host header = %#v, want %#v", got, want)
	}
}

func TestMiddlewareRejectsMalformedHeaderBeforeEngineOpen(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
	}{
		{name: "invalid name", header: "Bad Name", value: "value"},
		{name: "nul value", header: "X-Test", value: "bad\x00value"},
		{name: "invalid utf8 value", header: "X-Test", value: string([]byte{'b', 0xff})},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://authority.example/resource", nil)
			request.Header[test.header] = []string{test.value}
			transaction := serveRejectedRequest(t, request)
			if got := transaction.opens; got != 0 {
				t.Fatalf("engine opens = %d, want 0", got)
			}
		})
	}
}

func TestTraefikMiddlewareEntryPointSignature(t *testing.T) {
	var entryPoint func(context.Context, http.Handler, *Config, string) (http.Handler, error) = New
	if entryPoint == nil {
		t.Fatal("Traefik middleware New entry point is nil")
	}
}

func newTestMiddleware(t *testing.T, next http.Handler, transaction *recordingTransaction) *Middleware {
	t.Helper()
	return newTestMiddlewareWithTransaction(t, next, transaction)
}

func newTestMiddlewareWithTransaction(t *testing.T, next http.Handler, transaction Transaction) *Middleware {
	t.Helper()
	config := CreateConfig()
	config.EngineSocketPath = "/run/msconnector-test.sock"
	config.MaxRequestChunkBytes = 3
	config.MaxResponseChunkBytes = 2
	middleware, err := newWithEngine(next, config, "test", &recordingEngine{transaction: transaction})
	if err != nil {
		t.Fatal(err)
	}
	return middleware
}

type commitErrorTransaction struct {
	*recordingTransaction
	err         error
	commitCalls int
}

func (transaction *commitErrorTransaction) SetResponseCommit(context.Context, bool, bool) error {
	transaction.commitCalls++
	return transaction.err
}

type acknowledgementErrorTransaction struct {
	*recordingTransaction
	appliedErr error
	lateErr    error
}

func (transaction *acknowledgementErrorTransaction) AcknowledgeApplied(context.Context, Decision) error {
	return transaction.appliedErr
}

func (transaction *acknowledgementErrorTransaction) AcknowledgeLateLogOnly(context.Context, int) error {
	return transaction.lateErr
}

func newDeniedResponseRecording() *recordingTransaction {
	return &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, _ bool) Decision {
			if direction == DirectionResponse {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
}

func newLateAcknowledgementErrorTransaction(lateErr error) (*recordingTransaction, *acknowledgementErrorTransaction) {
	responseCalls := 0
	recording := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, end bool) Decision {
			if direction == DirectionResponse && !end {
				responseCalls++
				if responseCalls == 2 {
					return Decision{Action: ActionDeny, Status: http.StatusForbidden}
				}
			}
			return allowDecision()
		},
	}
	return recording, &acknowledgementErrorTransaction{
		recordingTransaction: recording,
		lateErr:              lateErr,
	}
}

func serveResponseScenario(t *testing.T, response http.ResponseWriter, target string, next http.Handler, transaction Transaction) {
	t.Helper()
	middleware := newTestMiddlewareWithTransaction(t, next, transaction)
	middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, target, nil))
}

func serveStoppedResponseScenario(t *testing.T, response http.ResponseWriter, target string, next http.Handler, transaction Transaction) {
	t.Helper()
	expectHostStop(t, func() { serveResponseScenario(t, response, target, next, transaction) })
}

func assertResponseIncomplete(t *testing.T, description string, recording *recordingTransaction) {
	t.Helper()
	if len(recording.closed) != 1 || !recording.closed[0].ResponseIncomplete || recording.closed[0].ResponseEOS {
		t.Fatalf("%s did not close incomplete: %#v", description, recording.closed)
	}
}

type trackingRequestBody struct {
	reader    *strings.Reader
	readBytes int
}

func newTrackingRequestBody(payload string) *trackingRequestBody {
	return &trackingRequestBody{reader: strings.NewReader(payload)}
}

func (body *trackingRequestBody) Read(buffer []byte) (int, error) {
	count, err := body.reader.Read(buffer)
	body.readBytes += count
	return count, err
}

func (*trackingRequestBody) Close() error { return nil }

func TestMiddlewareStreamsRequestAndResponseInBoundedChunks(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("ReadAll(request.Body) error = %v", err)
			return
		}
		if got, want := string(body), "request"; got != want {
			t.Errorf("request body = %q, want %q", got, want)
		}
		if _, err := writer.Write([]byte("result")); err != nil {
			t.Errorf("Write() error = %v", err)
		}
	}), transaction)

	request := httptest.NewRequest(http.MethodPost, "http://example.test/stream", strings.NewReader("request"))
	request.Header.Set("X-Request-Id", "transaction-1")
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)

	if got, want := response.Code, http.StatusOK; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	if got, want := response.Body.String(), "result"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	assertBoundedBodies(t, transaction.bodyCalls, DirectionRequest, 3, len("request"))
	assertBoundedBodies(t, transaction.bodyCalls, DirectionResponse, 2, len("result"))
	if len(transaction.closed) != 1 {
		t.Fatalf("Close calls = %d, want 1", len(transaction.closed))
	}
	summary := transaction.closed[0]
	if summary.RequestBodyBytes != int64(len("request")) || summary.ResponseBodyBytes != int64(len("result")) {
		t.Fatalf("unexpected body counters: %#v", summary)
	}
	if !summary.RequestEOS || !summary.ResponseEOS || !summary.ResponseCommitted {
		t.Fatalf("expected complete committed summary, got %#v", summary)
	}
	assertRequestBodyCallbacks(t, transaction, len("request"))
}

func assertRequestBodyCallbacks(t *testing.T, transaction *recordingTransaction, wantBytes int) {
	t.Helper()
	requestBodyEvents := 0
	requestBodyEndEvents := 0
	requestBodyBytes := 0
	for _, event := range transaction.events {
		if event == "request-body" {
			requestBodyEvents++
		}
	}
	for _, call := range transaction.bodyCalls {
		if call.direction != DirectionRequest {
			continue
		}
		requestBodyBytes += call.length
		if call.end {
			requestBodyEndEvents++
		}
	}
	if requestBodyEvents == 0 || requestBodyBytes != wantBytes || requestBodyEndEvents != 1 {
		t.Fatalf("request body callbacks = events:%d bytes:%d eos:%d, want events > 0 bytes:%d eos:1", requestBodyEvents, requestBodyBytes, requestBodyEndEvents, wantBytes)
	}
}

func TestMiddlewareDrainsRequestBeforeResponseHeadersWhenHandlerSkipsBody(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/ordering", strings.NewReader("request"))
	middleware.ServeHTTP(httptest.NewRecorder(), request)

	lastRequestBody := -1
	firstResponseHeaders := -1
	for index, event := range transaction.events {
		if event == "request-body" {
			lastRequestBody = index
		}
		if event == "response-headers" && firstResponseHeaders < 0 {
			firstResponseHeaders = index
		}
	}
	if lastRequestBody < 0 || firstResponseHeaders < 0 || lastRequestBody >= firstResponseHeaders {
		t.Fatalf("request body was not drained before response headers: events=%v", transaction.events)
	}
	if len(transaction.closed) != 1 || !transaction.closed[0].RequestEOS {
		t.Fatalf("request EOS was not recorded after pre-commit drain: %#v", transaction.closed)
	}
}

func TestMiddlewareAllowsInLimitRequestBodyBeforeResponseHeaders(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := io.ReadAll(request.Body); err != nil {
			t.Errorf("ReadAll(request.Body) error = %v", err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	source := newTrackingRequestBody("request")
	request := httptest.NewRequest(http.MethodPost, "http://example.test/in-limit", nil)
	request.ContentLength = int64(len("request"))
	request.Body = source
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)

	if got, want := response.Code, http.StatusNoContent; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	if got, want := source.readBytes, len("request"); got != want {
		t.Fatalf("source bytes = %d, want %d", got, want)
	}
	if len(transaction.closed) != 1 || !transaction.closed[0].RequestEOS {
		t.Fatalf("in-limit request did not complete at EOS: %#v", transaction.closed)
	}
}

func TestMiddlewareStreamsSkippedRequestBodyWithoutAggregatePolicy(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	source := newTrackingRequestBody("request")
	request := httptest.NewRequest(http.MethodPost, "http://example.test/over-limit-drain", nil)
	request.ContentLength = int64(len("request"))
	request.Body = source
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)

	assertCompleteRequestStream(t, transaction, response, source, len("request"))
}

func TestMiddlewareStreamsHandlerRequestBodyWithoutAggregatePolicy(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := io.ReadAll(request.Body); err != nil {
			t.Errorf("ReadAll(request.Body) error = %v", err)
		}
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	source := newTrackingRequestBody("request")
	request := httptest.NewRequest(http.MethodPost, "http://example.test/over-limit-handler", nil)
	request.ContentLength = int64(len("request"))
	request.Body = source
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)

	assertCompleteRequestStream(t, transaction, response, source, len("request"))
}

func assertCompleteRequestStream(t *testing.T, transaction *recordingTransaction, response *httptest.ResponseRecorder, source *trackingRequestBody, inputBytes int) {
	t.Helper()
	if response.Code != http.StatusNoContent {
		t.Fatalf("status=%d", response.Code)
	}
	if source.readBytes != inputBytes || len(transaction.closed) != 1 || !transaction.closed[0].RequestEOS {
		t.Fatal("request not completely inspected before response")
	}
	assertCompleteRequestCallbacks(t, transaction.bodyCalls, inputBytes)
	assertRequestCompletedBeforeResponse(t, transaction.events)
}

func assertCompleteRequestCallbacks(t *testing.T, calls []bodyCall, inputBytes int) {
	t.Helper()
	total := 0
	eos := 0
	for _, call := range calls {
		if call.direction == DirectionRequest {
			total += call.length
			if call.end {
				eos++
			}
		}
	}
	if total != inputBytes || eos != 1 {
		t.Fatalf("engine bytes=%d want=%d EOS=%d want=1", total, inputBytes, eos)
	}
}

func assertRequestCompletedBeforeResponse(t *testing.T, events []string) {
	t.Helper()
	lastRequest, firstResponse := -1, -1
	for index, event := range events {
		if event == "request-body" {
			lastRequest = index
		}
		if event == "response-headers" && firstResponse < 0 {
			firstResponse = index
		}
	}
	if lastRequest < 0 || firstResponse <= lastRequest {
		t.Fatalf("P3 preceded request completion: events=%v", events)
	}
}

func TestMiddlewareConfigRejectsRemovedRequestBodyOption(t *testing.T) {
	for _, value := range []int64{0, -1, 2, 1048576} {
		config := CreateConfig()
		config.MaxRequestBodyBytes = &value
		if _, err := normalizedConfig(config); err == nil || !strings.Contains(err.Error(), "was removed") {
			t.Fatalf("removed option %d: %v", value, err)
		}
	}
}

func TestMiddlewareConfigRequestBodyIdleTimeoutMatrix(t *testing.T) {
	for _, test := range []struct {
		name  string
		value int
		valid bool
	}{
		{name: "zero uses default", value: 0, valid: true},
		{name: "negative", value: -1},
		{name: "maximum", value: 60000, valid: true},
		{name: "above maximum", value: 60001},
		{name: "max int", value: int(^uint(0) >> 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := CreateConfig()
			config.EngineSocketPath = "/run/msconnector-test.sock"
			config.RequestBodyIdleTimeoutMillis = test.value
			_, err := normalizedConfig(config)
			if (err == nil) != test.valid {
				t.Fatalf("normalizedConfig(%d) error = %v, valid = %v", test.value, err, test.valid)
			}
		})
	}
}

type failingRequestBody struct{}

func (failingRequestBody) Read([]byte) (int, error) {
	return 0, errors.New("synthetic request-body read failure")
}

func (failingRequestBody) Close() error { return nil }

func TestMiddlewareFailsClosedWhenPreCommitRequestDrainFails(t *testing.T) {
	transaction := &recordingTransaction{}
	nextCalled := false
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/drain-error", nil)
	request.ContentLength = -1
	request.Body = failingRequestBody{}
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)

	if !nextCalled {
		t.Fatal("next handler was not reached before its response triggered the drain")
	}
	if got, want := response.Code, http.StatusInternalServerError; got != want {
		t.Fatalf("status = %d, want fail-closed status %d", got, want)
	}
	for _, event := range transaction.events {
		if event == "response-headers" {
			t.Fatalf("response headers evaluated after request drain failure: events=%v", transaction.events)
		}
	}
}

type blockingRequestBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingRequestBody() *blockingRequestBody {
	return &blockingRequestBody{started: make(chan struct{}), release: make(chan struct{})}
}

func (body *blockingRequestBody) Read([]byte) (int, error) {
	body.once.Do(func() { close(body.started) })
	<-body.release
	return 0, io.ErrClosedPipe
}

func (body *blockingRequestBody) Close() error {
	body.once.Do(func() { close(body.started) })
	select {
	case <-body.release:
	default:
		close(body.release)
	}
	return nil
}

func TestMiddlewareFailsClosedAndClosesIdleRequestBody(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	middleware.config.RequestBodyIdleTimeoutMillis = 10
	body := newBlockingRequestBody()
	request := httptest.NewRequest(http.MethodPost, "http://example.test/idle", nil)
	request.ContentLength = -1
	request.Body = body
	response := httptest.NewRecorder()
	started := time.Now()
	middleware.ServeHTTP(response, request)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("idle body drain took %s", elapsed)
	}
	if got, want := response.Code, http.StatusInternalServerError; got != want {
		t.Fatalf("status = %d, want fail-closed status %d", got, want)
	}
	if len(transaction.closed) != 1 || transaction.closed[0].RequestEOS {
		t.Fatalf("idle body incorrectly reached EOS: %#v", transaction.closed)
	}
	select {
	case <-body.release:
	default:
		t.Fatal("idle timeout did not close the request body")
	}
}

func TestMiddlewareRequestBodyIdleTimeoutAllowsActiveFollowUp(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := io.ReadAll(request.Body); err != nil {
			t.Errorf("active body read = %v", err)
		}
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	middleware.config.RequestBodyIdleTimeoutMillis = 100
	request := httptest.NewRequest(http.MethodPost, "http://example.test/active", strings.NewReader("active"))
	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, request)
	if got, want := response.Code, http.StatusNoContent; got != want {
		t.Fatalf("active follow-up status = %d, want %d", got, want)
	}
	if len(transaction.closed) != 1 || !transaction.closed[0].RequestEOS {
		t.Fatalf("active follow-up did not reach EOS: %#v", transaction.closed)
	}
}

func TestMiddlewareReusesAfterIdleTimeoutForLegitimateFollowUp(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/follow-up" {
			if _, err := io.ReadAll(request.Body); err != nil {
				t.Errorf("follow-up body read = %v", err)
			}
		}
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	middleware.config.RequestBodyIdleTimeoutMillis = 10
	firstBody := newBlockingRequestBody()
	first := httptest.NewRequest(http.MethodPost, "http://example.test/idle", nil)
	first.ContentLength = -1
	first.Body = firstBody
	firstResponse := httptest.NewRecorder()
	middleware.ServeHTTP(firstResponse, first)
	if got, want := firstResponse.Code, http.StatusInternalServerError; got != want {
		t.Fatalf("first status = %d, want fail-closed status %d", got, want)
	}
	second := httptest.NewRequest(http.MethodPost, "http://example.test/follow-up", strings.NewReader("ok"))
	secondResponse := httptest.NewRecorder()
	middleware.ServeHTTP(secondResponse, second)
	if got, want := secondResponse.Code, http.StatusNoContent; got != want {
		t.Fatalf("follow-up status = %d, want %d", got, want)
	}
	if transaction.opens != 2 || len(transaction.closed) != 2 || transaction.closed[0].RequestEOS || !transaction.closed[1].RequestEOS {
		t.Fatalf("same middleware did not isolate timeout and follow-up cleanup: opens=%d closed=%#v", transaction.opens, transaction.closed)
	}
}

func TestMiddlewareKeepsBodyDecisionWhenPreCommitDrainFindsP2Deny(t *testing.T) {
	transaction := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, _ bool) Decision {
			if direction == DirectionRequest {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "http://example.test/p2-deny", strings.NewReader("request"))
	middleware.ServeHTTP(response, request)

	if got, want := response.Code, http.StatusForbidden; got != want {
		t.Fatalf("status = %d, want preserved P2 denial %d", got, want)
	}
	if len(transaction.events) == 0 {
		t.Fatal("body decision produced no engine event")
	}
	for _, event := range transaction.events {
		if event == "response-headers" {
			t.Fatalf("response headers evaluated after P2 denial: events=%v", transaction.events)
		}
	}
}

func TestMiddlewareMarksEmptyRequestEOSWithoutBodyCallback(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	middleware.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.test/empty", nil))

	if len(transaction.closed) != 1 || !transaction.closed[0].RequestEOS {
		t.Fatalf("empty request was not closed at request EOS: %#v", transaction.closed)
	}
	for _, call := range transaction.bodyCalls {
		if call.direction == DirectionRequest {
			t.Fatalf("empty request unexpectedly produced request-body callback: %#v", transaction.bodyCalls)
		}
	}
}

func TestMiddlewareInspectsReadableZeroLengthBodyBeforeP3(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), transaction)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/zero-length-body", nil)
	request.ContentLength = 0
	request.Body = io.NopCloser(strings.NewReader(""))
	middleware.ServeHTTP(httptest.NewRecorder(), request)

	if len(transaction.closed) != 1 || !transaction.closed[0].RequestEOS {
		t.Fatalf("readable zero-length body did not reach request EOS: %#v", transaction.closed)
	}
	lastRequestBody := -1
	firstResponseHeaders := -1
	for index, event := range transaction.events {
		if event == "request-body" {
			lastRequestBody = index
		}
		if event == "response-headers" && firstResponseHeaders < 0 {
			firstResponseHeaders = index
		}
	}
	if lastRequestBody < 0 || firstResponseHeaders < 0 || lastRequestBody >= firstResponseHeaders {
		t.Fatalf("readable zero-length body bypassed P2 before P3: events=%v", transaction.events)
	}
}

func TestMiddlewarePreservesRequestContextForEveryEngineCallback(t *testing.T) {
	type requestContextKey struct{}
	key := requestContextKey{}
	requestContext := context.WithValue(context.Background(), key, "request-scope")
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("response"))
	}), transaction)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/context", nil).WithContext(requestContext)

	middleware.ServeHTTP(httptest.NewRecorder(), request)

	if len(transaction.contexts) == 0 {
		t.Fatal("engine did not receive a request context")
	}
	for _, value := range transaction.contexts {
		if got, want := value.Value(key), "request-scope"; got != want {
			t.Fatalf("engine callback context value = %q, want %q", got, want)
		}
	}
}

func TestInspectingRequestBodyUsesDirectContext(t *testing.T) {
	type requestContextKey struct{}
	key := requestContextKey{}
	requestContext := context.WithValue(context.Background(), key, "request-body-scope")
	transaction := &recordingTransaction{}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/request-body", nil).WithContext(requestContext)
	body := &inspectingRequestBody{
		request: request,
		source:  io.NopCloser(strings.NewReader("body")),
		state: &streamState{
			config: mustTestConfig(t),
			engine: transaction,
		},
	}

	if _, err := io.ReadAll(body); err != nil {
		t.Fatalf("ReadAll(body) error = %v", err)
	}
	if len(transaction.contexts) == 0 {
		t.Fatal("request-body processor did not receive a context")
	}
	for _, value := range transaction.contexts {
		if got, want := value.Value(key), "request-body-scope"; got != want {
			t.Fatalf("request-body context value = %q, want %q", got, want)
		}
	}
}

func TestRequestHeaderRejectionNeverReflectsHeaderValue(t *testing.T) {
	maliciousHeader := "<script>alert('request-header')</script>"
	nextCalled := false
	transaction := &recordingTransaction{
		headerDecision: func(direction Direction, _ []Header, _ bool) Decision {
			if direction == DirectionRequest {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}), transaction)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/reject", nil)
	request.Header.Set("X-Attacker-Input", maliciousHeader)
	response := httptest.NewRecorder()

	middleware.ServeHTTP(response, request)

	if nextCalled {
		t.Fatal("next handler ran after request-header rejection")
	}
	if got, want := response.Code, http.StatusForbidden; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	if got, want := response.Body.String(), "request rejected\n"; got != want {
		t.Fatalf("rejection body = %q, want %q", got, want)
	}
	if strings.Contains(response.Body.String(), maliciousHeader) {
		t.Fatalf("rejection reflected a request header: %q", response.Body.String())
	}
}

func TestReadFromUsesUnderlyingReaderFromAndKeepsChunksBounded(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		readerFrom, ok := writer.(io.ReaderFrom)
		if !ok {
			t.Error("wrapped ResponseWriter does not implement io.ReaderFrom")
			return
		}
		count, err := readerFrom.ReadFrom(&plainReader{reader: strings.NewReader("read-from")})
		if err != nil {
			t.Errorf("ReadFrom() error = %v", err)
		}
		if want := int64(len("read-from")); count != want {
			t.Errorf("ReadFrom() count = %d, want %d", count, want)
		}
	}), transaction)

	response := &readerFromResponseWriter{header: make(http.Header)}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/read-from", nil)
	middleware.ServeHTTP(response, request)

	if !response.readFromCalled {
		t.Fatal("underlying io.ReaderFrom fast path was not used")
	}
	if got, want := response.body.String(), "read-from"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	assertBoundedBodies(t, transaction.bodyCalls, DirectionResponse, 2, len("read-from"))
}

func TestReadFromEngineEOSErrorAfterHostCommitDoesNotWriteFailure(t *testing.T) {
	engineErr := errors.New("response eos engine unavailable")
	transaction := &recordingTransaction{
		bodyError: func(direction Direction, _ []byte, end bool) error {
			if direction == DirectionResponse && end {
				return engineErr
			}
			return nil
		},
	}
	var readFromErr error
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		readerFrom, ok := writer.(io.ReaderFrom)
		if !ok {
			t.Fatal("wrapped ResponseWriter does not implement io.ReaderFrom")
		}
		_, readFromErr = readerFrom.ReadFrom(&plainReader{reader: strings.NewReader("body")})
	}), transaction)
	response := &readerFromResponseWriter{header: make(http.Header)}

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/read-from-eos-error", nil))
	})

	if !errors.Is(readFromErr, engineErr) {
		t.Fatalf("ReadFrom() error = %v, want %v", readFromErr, engineErr)
	}
	if got, want := response.body.String(), "body"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	if strings.Contains(response.body.String(), "response rejected") {
		t.Fatalf("post-commit EOS error appended a synthetic failure body: %q", response.body.String())
	}
	if len(transaction.closed) != 1 || transaction.closed[0].ResponseEOS {
		t.Fatalf("post-commit EOS error fabricated response EOS: %#v", transaction.closed)
	}
	responseEOSCalls := 0
	for _, call := range transaction.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			responseEOSCalls++
		}
	}
	if responseEOSCalls != 1 {
		t.Fatalf("response EOS callbacks = %d, want 1 attempted callback", responseEOSCalls)
	}
}

func TestReadFromInitialZeroProgressPreservesPreCommitResponseDeny(t *testing.T) {
	const upstreamBody = "sensitive upstream body"
	transaction := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, end bool) Decision {
			if direction == DirectionResponse && !end {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
	var readFromCount int64
	var readFromErr error
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		readerFrom, ok := writer.(io.ReaderFrom)
		if !ok {
			t.Fatal("wrapped ResponseWriter does not implement io.ReaderFrom")
		}
		readFromCount, readFromErr = readerFrom.ReadFrom(&zeroThenReader{reader: strings.NewReader(upstreamBody)})
	}), transaction)
	response := &readerFromResponseWriter{header: make(http.Header)}

	middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/read-from-zero-deny", nil))

	if readFromErr != nil {
		t.Fatalf("ReadFrom() error = %v", readFromErr)
	}
	if got, want := readFromCount, int64(len(upstreamBody)); got != want {
		t.Fatalf("ReadFrom() count = %d, want %d", got, want)
	}
	if response.readFromCalled {
		t.Fatal("zero-progress pre-commit ReadFrom delegated around response controls")
	}
	if got, want := response.status, http.StatusForbidden; got != want {
		t.Fatalf("response status = %d, want %d", got, want)
	}
	if got, want := response.body.String(), "request rejected\n"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	if len(transaction.closed) != 1 || transaction.closed[0].ResponseEOS {
		t.Fatalf("rejected zero-progress ReadFrom fabricated response EOS: %#v", transaction.closed)
	}
}

func TestReadFromInitialSourceErrorDoesNotInventResponseEOS(t *testing.T) {
	sourceErr := errors.New("upstream response source failed")
	for _, test := range []struct {
		name string
		data string
	}{
		{name: "before_body", data: ""},
		{name: "after_body", data: "ok"},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertInitialSourceErrorDoesNotInventResponseEOS(t, test.data, sourceErr)
		})
	}
}

func assertInitialSourceErrorDoesNotInventResponseEOS(t *testing.T, data string, sourceErr error) {
	t.Helper()

	transaction := &recordingTransaction{}
	var readFromErr error
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		readerFrom, ok := writer.(io.ReaderFrom)
		if !ok {
			t.Fatal("wrapped ResponseWriter does not implement io.ReaderFrom")
		}
		_, readFromErr = readerFrom.ReadFrom(&errorReader{data: []byte(data), err: sourceErr})
	}), transaction)
	response := &readerFromResponseWriter{header: make(http.Header)}

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/read-from-source-error", nil))
	})

	if !errors.Is(readFromErr, sourceErr) {
		t.Fatalf("ReadFrom() error = %v, want %v", readFromErr, sourceErr)
	}
	if got, want := response.body.String(), data; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	if len(transaction.closed) != 1 || transaction.closed[0].ResponseEOS {
		t.Fatalf("initial source error fabricated response EOS: %#v", transaction.closed)
	}
	for _, call := range transaction.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("initial source error invoked a response EOS callback: %#v", transaction.bodyCalls)
		}
	}
}

func TestOptionalResponseWriterInterfacesArePreserved(t *testing.T) {
	transaction := &recordingTransaction{}
	state := &streamState{
		config: mustTestConfig(t),
		engine: transaction,
	}
	underlying := newAdvancedResponseWriter(t)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/interfaces", nil)
	writer := newResponseWriter(request, underlying, state)

	if _, ok := interface{}(writer).(http.Flusher); !ok {
		t.Fatal("wrapped ResponseWriter does not implement http.Flusher")
	}
	if _, ok := interface{}(writer).(http.Hijacker); !ok {
		t.Fatal("wrapped ResponseWriter does not implement http.Hijacker")
	}
	if _, ok := interface{}(writer).(http.Pusher); !ok {
		t.Fatal("wrapped ResponseWriter does not implement http.Pusher")
	}
	if _, ok := interface{}(writer).(io.ReaderFrom); !ok {
		t.Fatal("wrapped ResponseWriter does not implement io.ReaderFrom")
	}

	writer.Flush()
	if !underlying.flushed {
		t.Fatal("Flush was not forwarded")
	}
	if err := writer.Push("/asset.js", nil); err != nil {
		t.Fatalf("Push() error = %v", err)
	}
	if got, want := underlying.pushed, "/asset.js"; got != want {
		t.Fatalf("Push target = %q, want %q", got, want)
	}
	connection, _, err := writer.Hijack()
	if err != nil {
		t.Fatalf("Hijack() error = %v", err)
	}
	if connection != underlying.connection {
		t.Fatal("Hijack did not preserve the underlying connection")
	}
	_ = connection.Close()
}

func TestResponseWriteFlushesForwardedChunk(t *testing.T) {
	transaction := &recordingTransaction{}
	underlying := newAdvancedResponseWriter(t)
	defer underlying.connection.Close()
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if _, err := writer.Write([]byte("forwarded response")); err != nil {
			t.Errorf("Write() error = %v", err)
		}
	}), transaction)

	middleware.ServeHTTP(underlying, httptest.NewRequest(http.MethodGet, "http://example.test/flush", nil))

	if !underlying.flushed {
		t.Fatal("forwarded response bytes were not flushed to the underlying host writer")
	}
	if got, want := underlying.body.String(), "forwarded response"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
}

func TestPreCommitResponseDecisionDoesNotBufferOrForwardBody(t *testing.T) {
	transaction := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, _ bool) Decision {
			if direction == DirectionResponse {
				return Decision{Action: ActionDeny, Status: http.StatusUnavailableForLegalReasons}
			}
			return allowDecision()
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("sensitive response body"))
	}), transaction)

	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/deny", nil))

	if got, want := response.Code, http.StatusUnavailableForLegalReasons; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	if strings.Contains(response.Body.String(), "sensitive") {
		t.Fatalf("response unexpectedly contains upstream body: %q", response.Body.String())
	}
	if len(transaction.closed) != 1 || transaction.closed[0].ResponseEOS {
		t.Fatalf("rejected response should not invent EOS evidence: %#v", transaction.closed)
	}
}

func TestLateResponseDecisionDoesNotReplaceCommittedResponse(t *testing.T) {
	transaction := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, _ bool) Decision {
			if direction == DirectionResponse {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if _, err := writer.Write([]byte("already committed")); err != nil {
			t.Errorf("Write() error = %v", err)
		}
	}), transaction)

	response := httptest.NewRecorder()
	middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/late", nil))

	if got, want := response.Code, http.StatusOK; got != want {
		t.Fatalf("status = %d, want %d", got, want)
	}
	if got, want := response.Body.String(), "already committed"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	if len(transaction.closed) != 1 || transaction.closed[0].LateAction != "log_only" {
		t.Fatalf("late decision did not remain log-only: %#v", transaction.closed)
	}
}

func TestLateResponseDecisionDoesNotHijackTheHostConnection(t *testing.T) {
	transaction := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, _ bool) Decision {
			if direction == DirectionResponse {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
	underlying := newAdvancedResponseWriter(t)
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if _, err := writer.Write([]byte("already committed")); err != nil {
			t.Errorf("Write() error = %v", err)
		}
	}), transaction)

	middleware.ServeHTTP(underlying, httptest.NewRequest(http.MethodGet, "http://example.test/late", nil))

	if got, want := underlying.body.String(), "already committed"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	if underlying.hijackCalls != 0 {
		t.Fatalf("late decision unexpectedly hijacked the host connection %d times", underlying.hijackCalls)
	}
	if len(transaction.closed) != 1 || transaction.closed[0].LateAction != "log_only" {
		t.Fatalf("late decision did not remain log-only: %#v", transaction.closed)
	}
}

func TestIncompleteHostWriteDoesNotInventResponseEOS(t *testing.T) {
	transaction := &recordingTransaction{}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("response that the client did not receive"))
	}), transaction)
	response := &failingResponseWriter{header: make(http.Header)}

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/disconnect", nil))
	})

	if len(transaction.closed) != 1 {
		t.Fatalf("Close calls = %d, want 1", len(transaction.closed))
	}
	if transaction.closed[0].ResponseEOS {
		t.Fatalf("incomplete host write fabricated response EOS: %#v", transaction.closed[0])
	}
	for _, call := range transaction.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("incomplete host write invoked a response EOS callback: %#v", transaction.bodyCalls)
		}
	}
}

func TestEmptyHostWriteDoesNotInventResponseEOS(t *testing.T) {
	transaction := &recordingTransaction{}
	var writeErr error
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, writeErr = writer.Write(nil)
	}), transaction)
	response := &failingResponseWriter{header: make(http.Header)}

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/empty-disconnect", nil))
	})

	if !errors.Is(writeErr, io.ErrClosedPipe) {
		t.Fatalf("Write() error = %v, want %v", writeErr, io.ErrClosedPipe)
	}
	if len(transaction.closed) != 1 || transaction.closed[0].ResponseEOS {
		t.Fatalf("empty host write fabricated response EOS: %#v", transaction.closed)
	}
	for _, call := range transaction.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("empty host write invoked a response EOS callback: %#v", transaction.bodyCalls)
		}
	}
}

func TestResponseCommitErrorDoesNotInventResponseEOS(t *testing.T) {
	commitErr := errors.New("response commit acknowledgement failed")
	recording := &recordingTransaction{}
	transaction := &commitErrorTransaction{recordingTransaction: recording, err: commitErr}
	handlerContinued := false
	middleware := newTestMiddlewareWithTransaction(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("body that cannot be committed to the engine"))
		handlerContinued = true
	}), transaction)
	response := httptest.NewRecorder()

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/commit-error", nil))
	})

	if handlerContinued {
		t.Fatal("handler continued after response commit acknowledgement failed")
	}
	if got := response.Body.String(); got != "" {
		t.Fatalf("response body after commit acknowledgement failure = %q, want empty", got)
	}
	if len(recording.closed) != 1 || recording.closed[0].ResponseEOS {
		t.Fatalf("commit acknowledgement failure fabricated response EOS: %#v", recording.closed)
	}
	for _, call := range recording.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("commit acknowledgement failure invoked a response EOS callback: %#v", recording.bodyCalls)
		}
	}
}

func TestNoBodyResponseCommitErrorDoesNotInventResponseEOS(t *testing.T) {
	commitErr := errors.New("empty response commit acknowledgement failed")
	recording := &recordingTransaction{}
	transaction := &commitErrorTransaction{recordingTransaction: recording, err: commitErr}
	middleware := newTestMiddlewareWithTransaction(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), transaction)
	response := httptest.NewRecorder()

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/empty-commit-error", nil))
	})

	if got, want := response.Code, http.StatusOK; got != want {
		t.Fatalf("response status = %d, want %d", got, want)
	}
	if len(recording.closed) != 1 || recording.closed[0].ResponseEOS {
		t.Fatalf("empty response commit acknowledgement fabricated response EOS: %#v", recording.closed)
	}
}

func TestDirectResponseEOSErrorAtFinishMarksResponseIncomplete(t *testing.T) {
	engineErr := errors.New("response EOS engine unavailable")
	transaction := &recordingTransaction{
		bodyError: func(direction Direction, _ []byte, end bool) error {
			if direction == DirectionResponse && end {
				return engineErr
			}
			return nil
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("body"))
	}), transaction)
	response := httptest.NewRecorder()

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/direct-eos-error", nil))
	})

	if len(transaction.closed) != 1 || !transaction.closed[0].ResponseIncomplete || transaction.closed[0].ResponseEOS {
		t.Fatalf("direct response EOS error did not close incomplete: %#v", transaction.closed)
	}
}

func TestPreCommitDenialWriteFailureMarksResponseIncomplete(t *testing.T) {
	transaction := &recordingTransaction{
		bodyDecision: func(direction Direction, _ []byte, _ bool) Decision {
			if direction == DirectionResponse {
				return Decision{Action: ActionDeny, Status: http.StatusForbidden}
			}
			return allowDecision()
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("blocked response"))
	}), transaction)
	response := &failingResponseWriter{header: make(http.Header)}

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/denial-write-error", nil))
	})

	if len(transaction.closed) != 1 || !transaction.closed[0].ResponseIncomplete || transaction.closed[0].ResponseEOS {
		t.Fatalf("denial write failure did not close incomplete: %#v", transaction.closed)
	}
}

func TestPreCommitDenialDoesNotReenterCommitAfterAppliedOutcome(t *testing.T) {
	recording := newDeniedResponseRecording()
	transaction := &commitErrorTransaction{
		recordingTransaction: recording,
		err:                  errors.New("denial response commit failed"),
	}
	response := httptest.NewRecorder()
	serveResponseScenario(t, response, "http://example.test/denial-commit-error", http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("blocked response"))
	}), transaction)
	if transaction.commitCalls != 0 || response.Code != http.StatusForbidden || response.Body.String() != "request rejected\n" {
		t.Fatalf("applied denial = commits %d status %d body %q, want 0 403 complete denial", transaction.commitCalls, response.Code, response.Body.String())
	}
	if len(recording.closed) != 1 || recording.closed[0].ResponseIncomplete || recording.closed[0].ResponseEOS {
		t.Fatalf("applied denial cleanup = %#v, want one non-incomplete, non-EOS close", recording.closed)
	}
}

func TestEvaluationFailureCommitErrorMarksResponseIncomplete(t *testing.T) {
	recording := &recordingTransaction{
		bodyError: func(direction Direction, _ []byte, end bool) error {
			if direction == DirectionResponse && !end {
				return errors.New("response evaluation failed")
			}
			return nil
		},
	}
	transaction := &commitErrorTransaction{
		recordingTransaction: recording,
		err:                  errors.New("failure response commit failed"),
	}
	serveResponseScenario(t, httptest.NewRecorder(), "http://example.test/failure-commit-error", http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("body"))
	}), transaction)
	assertResponseIncomplete(t, "failure commit error", recording)
}

func TestPreCommitResponseEOSErrorFallbackMarksResponseIncomplete(t *testing.T) {
	transaction := &recordingTransaction{
		bodyError: func(direction Direction, _ []byte, end bool) error {
			if direction == DirectionResponse && end {
				return errors.New("pre-commit response EOS failed")
			}
			return nil
		},
	}
	middleware := newTestMiddleware(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), transaction)
	response := httptest.NewRecorder()

	middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/precommit-eos-error", nil))

	if got, want := response.Code, http.StatusInternalServerError; got != want {
		t.Fatalf("fallback status = %d, want %d", got, want)
	}
	if len(transaction.closed) != 1 || !transaction.closed[0].ResponseIncomplete || transaction.closed[0].ResponseEOS {
		t.Fatalf("pre-commit response EOS fallback did not close incomplete: %#v", transaction.closed)
	}
}

func TestPreCommitDenialAcknowledgementErrorMarksResponseIncomplete(t *testing.T) {
	recording := newDeniedResponseRecording()
	transaction := &acknowledgementErrorTransaction{
		recordingTransaction: recording,
		appliedErr:           errors.New("outcome acknowledgement failed"),
	}
	serveStoppedResponseScenario(t, httptest.NewRecorder(), "http://example.test/denial-ack-error", http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("blocked response"))
	}), transaction)
	assertResponseIncomplete(t, "denial acknowledgement error", recording)
}

func TestLateDecisionAcknowledgementErrorMarksResponseIncomplete(t *testing.T) {
	recording, transaction := newLateAcknowledgementErrorTransaction(errors.New("late outcome acknowledgement failed"))
	serveStoppedResponseScenario(t, httptest.NewRecorder(), "http://example.test/late-ack-error", http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("one"))
		_, _ = writer.Write([]byte("two"))
	}), transaction)
	assertResponseIncomplete(t, "late acknowledgement error", recording)
	if got, want := recording.closed[0].LateAction, ""; got != want {
		t.Fatalf("late action = %q, want %q", got, want)
	}
	for _, call := range recording.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("late acknowledgement error invoked a response EOS callback: %#v", recording.bodyCalls)
		}
	}
}

func TestReadFromLateDecisionAcknowledgementErrorDoesNotInventResponseEOS(t *testing.T) {
	recording, transaction := newLateAcknowledgementErrorTransaction(errors.New("late ReadFrom acknowledgement failed"))
	response := &readerFromResponseWriter{header: make(http.Header)}
	serveStoppedResponseScenario(t, response, "http://example.test/read-from-late-ack-error", http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		readerFrom, ok := writer.(io.ReaderFrom)
		if !ok {
			t.Fatal("wrapped ResponseWriter does not implement io.ReaderFrom")
		}
		_, _ = readerFrom.ReadFrom(&plainReader{reader: strings.NewReader("one-two")})
	}), transaction)

	if !response.readFromCalled {
		t.Fatal("ReaderFrom late-ack path did not delegate after the pre-commit chunk")
	}
	assertResponseIncomplete(t, "ReaderFrom late acknowledgement error", recording)
	for _, call := range recording.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("ReaderFrom late acknowledgement error invoked a response EOS callback: %#v", recording.bodyCalls)
		}
	}
}

func TestEngineErrorAfterCommittedResponseDoesNotInventResponseEOS(t *testing.T) {
	engineErr := errors.New("response engine unavailable")
	responseChunks := 0
	transaction := &recordingTransaction{
		bodyError: func(direction Direction, _ []byte, end bool) error {
			if direction != DirectionResponse || end {
				return nil
			}
			responseChunks++
			if responseChunks == 2 {
				return engineErr
			}
			return nil
		},
	}
	handlerContinued := false
	middleware := newTestMiddleware(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if _, err := writer.Write([]byte("ok")); err != nil {
			t.Fatalf("first Write() error = %v", err)
		}
		_, _ = writer.Write([]byte("later"))
		handlerContinued = true
	}), transaction)
	response := httptest.NewRecorder()

	expectHostStop(t, func() {
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/engine-error", nil))
	})

	if handlerContinued {
		t.Fatal("handler continued after post-commit engine failure")
	}
	if got, want := response.Body.String(), "ok"; got != want {
		t.Fatalf("response body = %q, want %q", got, want)
	}
	if len(transaction.closed) != 1 {
		t.Fatalf("Close calls = %d, want 1", len(transaction.closed))
	}
	if transaction.closed[0].ResponseEOS {
		t.Fatalf("post-commit engine error fabricated response EOS: %#v", transaction.closed[0])
	}
	for _, call := range transaction.bodyCalls {
		if call.direction == DirectionResponse && call.end {
			t.Fatalf("post-commit engine error invoked a response EOS callback: %#v", transaction.bodyCalls)
		}
	}
}

func assertBoundedBodies(t *testing.T, calls []bodyCall, direction Direction, maximum, wantBytes int) {
	t.Helper()
	bytesSeen := 0
	endSeen := false
	chunks := 0
	for _, call := range calls {
		if call.direction != direction {
			continue
		}
		chunks++
		if call.length > maximum {
			t.Fatalf("%s chunk length = %d, maximum = %d", direction, call.length, maximum)
		}
		bytesSeen += call.length
		endSeen = endSeen || call.end
	}
	if chunks == 0 {
		t.Fatalf("no %s body callbacks", direction)
	}
	if bytesSeen != wantBytes {
		t.Fatalf("%s body bytes = %d, want %d", direction, bytesSeen, wantBytes)
	}
	if !endSeen {
		t.Fatalf("no %s end-of-stream callback", direction)
	}
}

func mustTestConfig(t *testing.T) Config {
	t.Helper()
	config := CreateConfig()
	config.EngineSocketPath = "/run/msconnector-test.sock"
	normalized, err := normalizedConfig(config)
	if err != nil {
		t.Fatalf("normalizedConfig() error = %v", err)
	}
	return normalized
}

func TestCreateConfigFailsClosedUntilUDSEngineIsConfigured(t *testing.T) {
	config := CreateConfig()
	if config.EngineMode != "uds" {
		t.Fatalf("CreateConfig() EngineMode = %q, want secure uds default", config.EngineMode)
	}
	if _, err := New(context.Background(), http.NotFoundHandler(), config, "missing-uds"); err == nil {
		t.Fatal("New() accepted the secure default without an engineSocketPath")
	}

	config.EngineMode = "passthrough"
	if _, err := New(context.Background(), http.NotFoundHandler(), config, "explicit-passthrough"); err == nil {
		t.Fatal("New() accepted an always-allow passthrough mode")
	}

	config.EngineMode = "uds"
	config.EngineSocketPath = "/run/msconnector-test.sock"
	handler, err := New(context.Background(), http.NotFoundHandler(), config, "configured-uds")
	if handler == nil {
		t.Fatal("New() returned a nil handler for configured UDS mode")
	}
	if err != nil {
		t.Fatalf("New() rejected configured UDS mode: %v", err)
	}
}

type plainReader struct {
	reader io.Reader
}

func (reader *plainReader) Read(buffer []byte) (int, error) {
	return reader.reader.Read(buffer)
}

type zeroThenReader struct {
	reader io.Reader
	zero   bool
}

func (reader *zeroThenReader) Read(buffer []byte) (int, error) {
	if !reader.zero {
		reader.zero = true
		return 0, nil
	}
	return reader.reader.Read(buffer)
}

type errorReader struct {
	data []byte
	err  error
	read bool
}

func (reader *errorReader) Read(buffer []byte) (int, error) {
	if reader.read {
		return 0, reader.err
	}
	reader.read = true
	count := copy(buffer, reader.data)
	return count, reader.err
}

type readerFromResponseWriter struct {
	header         http.Header
	status         int
	body           bytes.Buffer
	readFromCalled bool
}

func (writer *readerFromResponseWriter) Header() http.Header {
	return writer.header
}

func (writer *readerFromResponseWriter) WriteHeader(status int) {
	if writer.status == 0 {
		writer.status = status
	}
}

func (writer *readerFromResponseWriter) Write(payload []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return writer.body.Write(payload)
}

func (writer *readerFromResponseWriter) ReadFrom(source io.Reader) (int64, error) {
	writer.readFromCalled = true
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return writer.body.ReadFrom(source)
}

type advancedResponseWriter struct {
	readerFromResponseWriter
	flushed     bool
	pushed      string
	connection  net.Conn
	hijackCalls int
}

func newAdvancedResponseWriter(t *testing.T) *advancedResponseWriter {
	t.Helper()
	connection, peer := net.Pipe()
	_ = peer.Close()
	return &advancedResponseWriter{
		readerFromResponseWriter: readerFromResponseWriter{header: make(http.Header)},
		connection:               connection,
	}
}

func (writer *advancedResponseWriter) Flush() {
	writer.flushed = true
}

func (writer *advancedResponseWriter) Push(target string, _ *http.PushOptions) error {
	writer.pushed = target
	return nil
}

func (writer *advancedResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	writer.hijackCalls++
	return writer.connection, bufio.NewReadWriter(bufio.NewReader(writer.connection), bufio.NewWriter(writer.connection)), nil
}

type failingResponseWriter struct {
	header http.Header
	status int
}

func (writer *failingResponseWriter) Header() http.Header {
	return writer.header
}

func (writer *failingResponseWriter) WriteHeader(status int) {
	if writer.status == 0 {
		writer.status = status
	}
}

func (writer *failingResponseWriter) Write(_ []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return 0, io.ErrClosedPipe
}

func TestRemovedBodyOptionJSONIsRejected(t *testing.T) {
	for _, key := range []string{
		"maxRequestBodyBytes", "MaxRequestBodyBytes", "MAXREQUESTBODYBYTES", "mAxReQuEsTbOdYbYtEs",
		"maxResponseBodyBytes", "MaxResponseBodyBytes", "MAXRESPONSEBODYBYTES", "mAxReSpOnSeBoDyByTeS",
	} {
		for _, value := range []string{"null", "0", "1048576"} {
			t.Run(key+"/"+value, func(t *testing.T) {
				var config Config
				err := json.Unmarshal([]byte(`{"`+key+`":`+value+`}`), &config)
				if err == nil || !strings.Contains(err.Error(), "was removed") {
					t.Fatalf("key=%s value=%s error=%v", key, value, err)
				}
			})
		}
	}
}

func TestRemovedResponseBodyOptionIsRejected(t *testing.T) {
	for _, value := range []string{"null", "0", "1048576"} {
		var config Config
		if err := json.Unmarshal([]byte(`{"maxResponseBodyBytes":`+value+`}`), &config); err == nil || !strings.Contains(err.Error(), "was removed") {
			t.Fatalf("value=%s error=%v", value, err)
		}
	}
	config := CreateConfig()
	value := int64(0)
	config.MaxResponseBodyBytes = &value
	if err := validateConfigLimits(*config); err == nil {
		t.Fatal("host decoder legacy response option accepted")
	}
}

// This opt-in regression distinguishes a policy-requested host abort from a
// fabricated acknowledgement. Real Yaegi/H2 transport is tested separately.
func TestStrictLateResponseRequestsHostAbort(t *testing.T) {
	transaction := &recordingTransaction{bodyDecision: func(direction Direction, _ []byte, end bool) Decision {
		if direction == DirectionResponse && end {
			return Decision{Action: ActionDeny, Status: 403}
		}
		return allowDecision()
	}}
	config := CreateConfig()
	config.EngineSocketPath = "/private/engine.sock"
	config.Phase4Mode = "strict"
	handler, err := newWithEngine(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("first")) }), config, "strict", &recordingEngine{transaction: transaction})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Errorf("ServeHTTP(strict late deny) panic = %v, want ErrAbortHandler", got)
		}
		if len(transaction.closed) != 1 {
			t.Fatalf("Close(strict) calls = %d, want 1", len(transaction.closed))
		}
		summary := transaction.closed[0]
		if !summary.ResponseIncomplete || summary.LateAction != "strict_abort_requested" {
			t.Errorf("Close(strict) summary = %+v, want incomplete strict_abort_requested", summary)
		}
	}()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.test/", nil).WithContext(context.Background()))
}

func TestPhase4ModeRejectsUnknownPolicy(t *testing.T) {
	config := CreateConfig()
	config.EngineSocketPath = "/private/engine.sock"
	config.Phase4Mode = "typo"
	if _, err := normalizedConfig(config); err == nil {
		t.Error("normalizedConfig(typo) error = nil, want invalid policy")
	}
}

func TestPhase4ModeDefaultsToOffAndAcceptsExplicitPolicies(t *testing.T) {
	if got := CreateConfig().Phase4Mode; got != "off" {
		t.Errorf("CreateConfig().Phase4Mode = %q, want off", got)
	}
	for _, mode := range []string{"", "off", "safe", "strict"} {
		t.Run(mode, func(t *testing.T) {
			config, err := normalizedConfig(&Config{EngineSocketPath: "/private/engine.sock", Phase4Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want := mode
			if want == "" {
				want = "off"
			}
			if config.Phase4Mode != want {
				t.Errorf("normalized phase4Mode = %q, want %q", config.Phase4Mode, want)
			}
		})
	}
}

func TestPhase4OffPreservesNativeResponseInspectionAndIntervention(t *testing.T) {
	cases := []struct {
		name       string
		denyAtEnd  bool
		wantStatus int
		wantBody   string
	}{
		{name: "before-commit", wantStatus: http.StatusForbidden},
		{name: "after-commit", denyAtEnd: true, wantStatus: http.StatusOK, wantBody: "response inspected in off mode"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			checkPhase4OffResponse(t, test.denyAtEnd, test.wantStatus, test.wantBody)
		})
	}
}

func phase4OffBodyDecision(denyAtEnd bool) func(Direction, []byte, bool) Decision {
	return func(direction Direction, _ []byte, end bool) Decision {
		if direction == DirectionResponse && end == denyAtEnd {
			return Decision{Action: ActionDeny, Status: http.StatusForbidden}
		}
		return allowDecision()
	}
}

func checkPhase4OffResponse(t *testing.T, denyAtEnd bool, wantStatus int, wantBody string) {
	t.Helper()
	transaction := &recordingTransaction{bodyDecision: phase4OffBodyDecision(denyAtEnd)}
	config := CreateConfig()
	config.EngineSocketPath = "/private/engine.sock"
	config.Phase4Mode = "off"
	handler, err := newWithEngine(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("response inspected in off mode"))
	}), config, "off", &recordingEngine{transaction: transaction})
	if err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	handler.ServeHTTP(writer, httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	if wantBody != "" && writer.Body.String() != wantBody {
		t.Errorf("late deny response body = %q, want %q", writer.Body.String(), wantBody)
	}
	if writer.Code != wantStatus {
		t.Errorf("status = %d, want %d", writer.Code, wantStatus)
	}
	checkPhase4OffSummary(t, transaction, denyAtEnd)
}

func checkPhase4OffSummary(t *testing.T, transaction *recordingTransaction, denyAtEnd bool) {
	t.Helper()
	if len(transaction.closed) != 1 {
		t.Fatalf("Close calls = %d, want 1", len(transaction.closed))
	}
	summary := transaction.closed[0]
	if summary.ResponseBodyChunks == 0 {
		t.Error("off mode skipped response inspection")
	}
	if denyAtEnd && (summary.ResponseIncomplete || summary.LateAction != "log_only") {
		t.Errorf("late deny summary = %+v, want complete log_only", summary)
	}
}

func TestCompleteDenialSurvivesDownstreamAbort(t *testing.T) {
	transaction := &recordingTransaction{headerDecision: func(direction Direction, _ []Header, _ bool) Decision {
		if direction == DirectionResponse {
			return Decision{Action: ActionDeny, Status: 403}
		}
		return allowDecision()
	}}
	handler := newTestMiddleware(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		panic(http.ErrAbortHandler)
	}), transaction)
	writer := httptest.NewRecorder()
	handler.ServeHTTP(writer, httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	if writer.Code != 403 {
		t.Errorf("ServeHTTP(complete denial then abort) status = %d, want 403", writer.Code)
	}
}

func TestUnrelatedDownstreamPanicEscapes(t *testing.T) {
	transaction := &recordingTransaction{}
	handler := newTestMiddleware(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("unrelated") }), transaction)
	defer func() {
		if got := recover(); got != "unrelated" {
			t.Errorf("ServeHTTP(unrelated panic) = %v, want unrelated", got)
		}
	}()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
}
