// SPDX-License-Identifier: Apache-2.0

package native_middleware

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type strictH1TestTransaction struct {
	trace           *[]string
	ackErr          error
	status          int
	denyResponseEnd bool
	closed          chan Summary
}

func (*strictH1TestTransaction) ProcessHeaders(context.Context, Direction, []Header, bool) (Decision, error) {
	return allowDecision(), nil
}
func (transaction *strictH1TestTransaction) ProcessBody(_ context.Context, direction Direction, _ []byte, end bool) (Decision, error) {
	if transaction.denyResponseEnd && direction == DirectionResponse && end {
		return Decision{Action: ActionDeny, Status: 403}, nil
	}
	return allowDecision(), nil
}
func (transaction *strictH1TestTransaction) Close(_ context.Context, summary Summary) {
	if transaction.closed != nil {
		transaction.closed <- summary
	}
}
func (transaction *strictH1TestTransaction) AcknowledgeStrictAbort(ctx context.Context, status int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("unbounded acknowledgement")
	}
	*transaction.trace = append(*transaction.trace, "ack")
	transaction.status = status
	return transaction.ackErr
}

type strictH1TestConnection struct {
	net.Conn
	trace    *[]string
	closeErr error
}

func (connection *strictH1TestConnection) Close() error {
	*connection.trace = append(*connection.trace, "close")
	err := connection.Conn.Close()
	if connection.closeErr != nil {
		return connection.closeErr
	}
	return err
}

type strictH1TestWriter struct {
	*httptest.ResponseRecorder
	connection net.Conn
	trace      *[]string
	hijackErr  error
}

func (writer *strictH1TestWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	*writer.trace = append(*writer.trace, "hijack")
	if writer.hijackErr != nil {
		return nil, nil, writer.hijackErr
	}
	return writer.connection, nil, nil
}

func assertStrictH1ConfirmationIdempotent(t *testing.T, writer interface{ confirmStrictH1Abort() }, trace *[]string, want []string, acknowledged bool) {
	t.Helper()
	if !acknowledged {
		return
	}
	writer.confirmStrictH1Abort()
	if !reflect.DeepEqual(*trace, want) {
		t.Fatal("duplicate close or acknowledgement")
	}
}

func assertStrictH1ConfirmationState(t *testing.T, state *streamState, transaction *strictH1TestTransaction, trace []string, incomplete bool) {
	t.Helper()
	if state.responseIncomplete != incomplete || state.responseEOS {
		t.Fatal("confirmation changed EOS/incomplete semantics")
	}
	if len(trace) > 0 && trace[len(trace)-1] == "ack" && transaction.status != 200 {
		t.Fatalf("visible status=%d", transaction.status)
	}
}

func TestStrictH1ConfirmationRequiresExecutedClose(t *testing.T) {
	cases := []struct {
		name, mode, protocol, late  string
		committed, incomplete       bool
		hijackErr, closeErr, ackErr error
		want                        []string
		acknowledged                bool
	}{
		{"strict-success", "strict", "HTTP/1.1", "strict_abort_requested", true, true, nil, nil, nil, []string{"hijack", "close", "ack"}, true},
		{"strict-h10", "strict", "HTTP/1.0", "strict_abort_requested", true, true, nil, nil, nil, []string{"hijack", "close", "ack"}, true},
		{"off", "off", "HTTP/1.1", "strict_abort_requested", true, true, nil, nil, nil, nil, false},
		{"safe", "safe", "HTTP/1.1", "strict_abort_requested", true, true, nil, nil, nil, nil, false},
		{"h2", "strict", "HTTP/2.0", "strict_abort_requested", true, true, nil, nil, nil, nil, false},
		{"missing-decision", "strict", "HTTP/1.1", "", true, true, nil, nil, nil, nil, false},
		{"uncommitted", "strict", "HTTP/1.1", "strict_abort_requested", false, true, nil, nil, nil, nil, false},
		{"complete", "strict", "HTTP/1.1", "strict_abort_requested", true, false, nil, nil, nil, nil, false},
		{"hijack-failure", "strict", "HTTP/1.1", "strict_abort_requested", true, true, errors.New("hijack failed"), nil, nil, []string{"hijack"}, false},
		{"close-failure", "strict", "HTTP/1.1", "strict_abort_requested", true, true, nil, errors.New("close failed"), nil, []string{"hijack", "close"}, false},
		{"ack-failure", "strict", "HTTP/1.1", "strict_abort_requested", true, true, nil, nil, errors.New("ack failed"), []string{"hijack", "close", "ack"}, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var trace []string
			local, peer := net.Pipe()
			defer peer.Close()
			defer local.Close()
			transaction := &strictH1TestTransaction{trace: &trace, ackErr: test.ackErr}
			target := &strictH1TestWriter{httptest.NewRecorder(), &strictH1TestConnection{local, &trace, test.closeErr}, &trace, test.hijackErr}
			state := &streamState{config: Config{Phase4Mode: test.mode}, metadata: Metadata{HTTPVersion: test.protocol}, engine: transaction, responseCommitted: test.committed, responseIncomplete: test.incomplete, responseStatus: 200, lateAction: test.late}
			request := httptest.NewRequest("GET", "http://example.test/", nil)
			cancelled, cancel := context.WithCancel(request.Context())
			cancel()
			request = request.WithContext(cancelled)
			writer := newResponseWriter(request, target, state)
			writer.confirmStrictH1Abort()
			if !reflect.DeepEqual(trace, test.want) {
				t.Fatalf("operations=%v, want %v", trace, test.want)
			}
			if (state.lateAction == "strict_abort_acknowledged") != test.acknowledged {
				t.Fatalf("lateAction=%q", state.lateAction)
			}
			assertStrictH1ConfirmationState(t, state, transaction, trace, test.incomplete)
			assertStrictH1ConfirmationIdempotent(t, writer, &trace, test.want, test.acknowledged)
		})
	}
}

func strictH1Result(command, action byte, status int, transactionID, ruleID string) []byte {
	payload := make([]byte, 14+len(transactionID)+len(ruleID))
	payload[0] = command
	payload[2] = action
	payload[3] = 5 // Common phase.h wire value; keep fixture independent of the client constant.
	binary.BigEndian.PutUint16(payload[4:6], uint16(status))
	binary.BigEndian.PutUint16(payload[8:10], uint16(len(transactionID)))
	binary.BigEndian.PutUint16(payload[10:12], uint16(len(ruleID)))
	copy(payload[14:], transactionID)
	copy(payload[14+len(transactionID):], ruleID)
	return payload
}
func strictH1Pending() udsResult {
	return udsResult{action: udsActionDeny, status: 403, phase: 5, transactionID: "server-txn", ruleID: "rule-4"}
}

func serveStrictH1AbortLifecycle(peer net.Conn) error {
	for _, want := range []byte{udsOpcodeOutcome, udsOpcodeFinish, udsOpcodeDestroy} {
		opcode, payload, err := readUDSFrame(peer)
		if err != nil {
			return err
		}
		if opcode != want {
			return errors.New("wrong lifecycle opcode")
		}
		action, err := strictH1LifecycleAction(want, payload)
		if err != nil {
			return err
		}
		if err := writeUDSConnectionFrame(peer, udsOpcodeResult, strictH1Result(want, action, 200, "server-txn", "rule-4")); err != nil {
			return err
		}
	}
	return nil
}

func strictH1LifecycleAction(opcode byte, payload []byte) (byte, error) {
	if opcode != udsOpcodeOutcome {
		return udsActionAllow, nil
	}
	if len(payload) != 4 || payload[0] != udsActionConnectionAbort || payload[1] != udsOutcomeApplied || binary.BigEndian.Uint16(payload[2:]) != 200 {
		return 0, errors.New("wrong abort outcome")
	}
	return udsActionConnectionAbort, nil
}

func TestStrictH1AbortACKClosesIncompleteLifecycleWithCancelledRequest(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() { done <- serveStrictH1AbortLifecycle(peer) }()
	transaction := &unixSocketTransaction{connection: local, metadata: Metadata{HTTPVersion: "HTTP/1.1"}, timeout: time.Second, begun: true, pendingLate: strictH1Pending()}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := transaction.AcknowledgeStrictAbort(ctx, 200); err != nil {
		t.Fatal(err)
	}
	if err := transaction.AcknowledgeStrictAbort(ctx, 200); err == nil {
		t.Fatal("duplicate acknowledgement accepted")
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if err := transaction.CloseChecked(cancelled, Summary{ResponseIncomplete: true}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !transaction.strictAbortAcknowledged || !transaction.closed || transaction.connection != nil {
		t.Fatal("acknowledged lifecycle not closed")
	}
}

func TestStrictH1AbortACKRejectsForeignServerResult(t *testing.T) {
	for _, test := range []struct {
		name, txn, rule string
		action          byte
		status          int
	}{
		{"transaction", "foreign", "rule-4", udsActionConnectionAbort, 200},
		{"rule", "server-txn", "foreign", udsActionConnectionAbort, 200},
		{"action", "server-txn", "rule-4", udsActionLogOnly, 200},
		{"status", "server-txn", "rule-4", udsActionConnectionAbort, 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer peer.Close()
			_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() {
				_, _, err := readUDSFrame(peer)
				if err == nil {
					err = writeUDSConnectionFrame(peer, udsOpcodeResult, strictH1Result(udsOpcodeOutcome, test.action, test.status, test.txn, test.rule))
				}
				done <- err
			}()
			transaction := &unixSocketTransaction{connection: local, metadata: Metadata{HTTPVersion: "HTTP/1.1"}, timeout: time.Second, begun: true, pendingLate: strictH1Pending()}
			if err := transaction.AcknowledgeStrictAbort(context.Background(), 200); err == nil {
				t.Fatal("foreign outcome accepted")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if transaction.strictAbortAcknowledged || transaction.connection != nil {
				t.Fatal("failed outcome retained live acknowledged connection")
			}
		})
	}
}

func TestAbortResultCannotBecomeOrdinaryEngineDecision(t *testing.T) {
	for _, command := range []byte{udsOpcodeBegin, udsOpcodeResponseEOS, udsOpcodeFinish, udsOpcodeDestroy} {
		if _, err := parseUDSResult(strictH1Result(command, udsActionConnectionAbort, 200, "txn", "rule"), command); err == nil {
			t.Fatalf("abort accepted for opcode %d", command)
		}
	}
}

var _ http.Hijacker = (*strictH1TestWriter)(nil)

// This is an HTTP/1 unit integration test of the actual net/http transport;
// the separately required Traefik/Yaegi run supplies host qualification.
type strictH1TestOpener struct{ transaction Transaction }

func (opener strictH1TestOpener) Open(context.Context, Metadata) (Transaction, error) {
	return opener.transaction, nil
}

func TestStrictH1ActualServerClosesWithoutChunkTerminator(t *testing.T) {
	var trace []string
	closed := make(chan Summary, 1)
	transaction := &strictH1TestTransaction{trace: &trace, denyResponseEnd: true, closed: closed}
	config := CreateConfig()
	config.EngineSocketPath = "/private/engine.sock"
	config.Phase4Mode = "strict"
	handler, err := newWithEngine(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("already visible"))
		writer.(http.Flusher).Flush()
	}), config, "strict-h1-unit", strictH1TestOpener{transaction})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(response.Body)
	if response.StatusCode != 200 || string(body) != "already visible" || !errors.Is(readErr, io.ErrUnexpectedEOF) {
		t.Fatalf("wire status=%d body=%q readErr=%v", response.StatusCode, string(body), readErr)
	}
	select {
	case summary := <-closed:
		if !summary.ResponseIncomplete || summary.ResponseEOS || summary.LateAction != "strict_abort_acknowledged" {
			t.Fatalf("summary=%+v", summary)
		}
		if !reflect.DeepEqual(trace, []string{"ack"}) {
			t.Fatalf("ack trace=%v", trace)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("transaction cleanup did not finish")
	}
}

func TestLogOnlyOutcomeRejectsUnrequestedAbortACK(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, _, err := readUDSFrame(peer)
		if err == nil {
			err = writeUDSConnectionFrame(peer, udsOpcodeResult, strictH1Result(udsOpcodeOutcome, udsActionConnectionAbort, 200, "server-txn", "rule-4"))
		}
		done <- err
	}()
	transaction := &unixSocketTransaction{connection: local, metadata: Metadata{HTTPVersion: "HTTP/1.1"}, timeout: time.Second, begun: true}
	if err := transaction.AcknowledgeLateLogOnly(context.Background(), 200); err == nil {
		t.Fatal("unrequested abort accepted as log-only acknowledgement")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if transaction.strictAbortAcknowledged || transaction.connection != nil {
		t.Fatal("contradictory acknowledgement retained connection")
	}
}

func TestStrictACKRejectsCommonResponseHeadersWirePhase(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	payload := strictH1Result(udsOpcodeResponseEOS, udsActionDeny, 403, "server-txn", "rule-4")
	payload[3] = 4 // MSCONNECTOR_PHASE_RESPONSE_HEADERS, not response body/P4.
	pending, err := parseUDSResult(payload, udsOpcodeResponseEOS)
	if err != nil {
		t.Fatal(err)
	}
	transaction := &unixSocketTransaction{connection: local, metadata: Metadata{HTTPVersion: "HTTP/1.1"}, timeout: time.Second, begun: true, pendingLate: pending}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := transaction.AcknowledgeStrictAbort(cancelled, 200); !errors.Is(err, errUDSEngineProtocol) {
		t.Fatalf("P3 RESULT reached abort exchange: %v", err)
	}
	if transaction.strictAbortAcknowledged {
		t.Fatal("P3 result acknowledged as P4 abort")
	}
}

type holdTestEngine struct{ tx *holdTestTransaction }

func (e holdTestEngine) Open(context.Context, Metadata) (Transaction, error) { return e.tx, nil }

type holdTestTransaction struct {
	denyRequest, denyResponse bool
	requestEOS, responseEOS   bool
}

func (tx *holdTestTransaction) ProcessHeaders(_ context.Context, direction Direction, _ []Header, _ bool) (Decision, error) {
	if direction == DirectionResponse && tx.denyResponse {
		return Decision{Action: ActionDeny, Status: http.StatusForbidden}, nil
	}
	return allowDecision(), nil
}
func (tx *holdTestTransaction) ProcessBody(_ context.Context, direction Direction, _ []byte, end bool) (Decision, error) {
	if end && direction == DirectionRequest {
		tx.requestEOS = true
		if tx.denyRequest {
			return Decision{Action: ActionDeny, Status: http.StatusForbidden}, nil
		}
	}
	if end && direction == DirectionResponse {
		tx.responseEOS = true
	}
	return allowDecision(), nil
}
func (*holdTestTransaction) Close(context.Context, Summary) {}

type requestHoldFixture struct {
	name                  string
	p2, p3                bool
	wantStatus, wantCalls int
}

func requestHoldFixtureConfig(t *testing.T) (*Config, string) {
	t.Helper()
	config := CreateConfig()
	config.EngineSocketPath = "/test/engine.sock"
	directory := t.TempDir()
	reflect.ValueOf(config).Elem().FieldByName("RequestHoldDirectory").SetString(directory)
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	config.MaxRequestChunkBytes = 2
	return config, directory
}

func requestHoldFixtureHandler(t *testing.T, tx *holdTestTransaction, recorder *httptest.ResponseRecorder, calls *int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if !tx.requestEOS {
			t.Error("handler ran before P2 EOS")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != "benign fixture" {
			t.Errorf("replayed body %q, err=%v", data, err)
		}
		w.Header().Set("X-From-App", "test")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("first-"))
		if !tx.denyResponse && (recorder.Body.String() != "first-" || tx.responseEOS) {
			t.Error("first response bytes did not arrive before response EOS")
		}
		_, _ = w.Write([]byte("second"))
	}
}

func runRequestHoldFixture(t *testing.T, test requestHoldFixture) {
	t.Helper()
	tx := &holdTestTransaction{denyRequest: test.p2, denyResponse: test.p3}
	recorder := httptest.NewRecorder()
	config, directory := requestHoldFixtureConfig(t)
	calls := 0
	next := requestHoldFixtureHandler(t, tx, recorder, &calls)
	middleware, err := newWithEngine(next, config, "test", holdTestEngine{tx})
	if err != nil {
		t.Fatal(err)
	}
	middleware.ServeHTTP(recorder, httptest.NewRequest("POST", "http://example.test/", strings.NewReader("benign fixture")))
	if recorder.Code != test.wantStatus || calls != test.wantCalls {
		t.Fatalf("status=%d, handler calls=%d", recorder.Code, calls)
	}
	if test.p3 && (recorder.Result().Header.Get("X-From-App") != "" || strings.Contains(recorder.Body.String(), "first-")) {
		t.Error("application response passed a P3 deny")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("request spool was not cleaned: %v, %v", entries, err)
	}
}

func TestRequestHoldGatesP2AndP3WithoutWaitingForP4(t *testing.T) {
	// Build against Parent before the optional hold feature lands. Strict
	// hold validation must select the candidate Parent and require PASS.
	if _, ok := reflect.TypeOf(Config{}).FieldByName("RequestHoldDirectory"); !ok {
		t.Skip("selected Parent does not expose optional native request holding")
	}
	for _, test := range []requestHoldFixture{
		{"allow", false, false, 200, 1},
		{"deny request at EOS", true, false, 403, 0},
		{"deny response headers", false, true, 403, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			runRequestHoldFixture(t, test)
		})
	}
}
