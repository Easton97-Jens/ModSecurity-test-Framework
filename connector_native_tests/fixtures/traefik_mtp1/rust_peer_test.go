// SPDX-License-Identifier: Apache-2.0
//go:build rustinterop

package response_observer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// TestRustMTP1Peer uses the unchanged actual Parent middleware/provenance client.
// It is compiled only for the explicit cross-implementation component lane.
func TestRustMTP1Peer(t *testing.T) {
	mtp, mrc := os.Getenv("MSC_MTP_SOCKET"), os.Getenv("MSC_MRC_SOCKET")
	address, pid := os.Getenv("MSC_AUTH_ADDRESS"), os.Getenv("MSC_OWNER_PID")
	if mtp == "" || mrc == "" || address == "" || pid == "" {
		t.Fatal("explicit Rust peer configuration required")
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	for index, name := range []string{"allow", "p1", "p2", "p4"} {
		t.Run(name, func(t *testing.T) {
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(provenanceHeader) != "" || r.Header.Get(responseHandleHeader) != "" {
					t.Error("private selectors reached the upstream")
					return
				}
				w.Header().Set("Content-Type", "text/plain")
				body := "ordinary response\n"
				if name == "p4" {
					body = "rust-phase-4\n"
				}
				if _, err := io.WriteString(w, body); err != nil {
					t.Error("upstream write failed")
				}
			})
			confirm, err := New(context.Background(), upstream, &Config{
				SocketPath: mrc, TimeoutMillis: 1000, ConfirmProvenance: true,
			}, "rust-confirm")
			if err != nil {
				t.Fatal("confirmation middleware setup failed")
			}
			forwardAuth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
				if err != nil {
					t.Error("request body read failed")
					return
				}
				request, err := http.NewRequestWithContext(r.Context(), "POST", "http://"+address+"/auth", bytes.NewReader(body))
				if err != nil {
					t.Error("authorization request setup failed")
					return
				}
				request.Header = r.Header.Clone()
				request.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
				reply, err := client.Do(request)
				if err != nil {
					t.Error("Rust authorization request failed")
					return
				}
				defer reply.Body.Close()
				payload, err := io.ReadAll(io.LimitReader(reply.Body, 4096))
				if err != nil {
					t.Error("authorization reply read failed")
					return
				}
				if reply.StatusCode != 200 {
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(reply.StatusCode)
					if _, err := w.Write(payload); err != nil {
						t.Error("terminal reply write failed")
					}
					return
				}
				confirm.ServeHTTP(w, r)
			})
			outer, err := New(context.Background(), forwardAuth, &Config{
				SocketPath: mrc, ProvenanceSocketPath: mtp, TimeoutMillis: 1000,
				RunID: "go-rust-mtp1", TransportCaseID: name,
			}, "rust-reserve")
			if err != nil {
				t.Fatal("reservation middleware setup failed")
			}
			body := "marker=ordinary"
			if name == "p2" {
				body = "marker=rust-phase-2"
			}
			request := httptest.NewRequest("POST", "http://example.test/"+name, strings.NewReader(body))
			request.RemoteAddr = "127.0.0.1:12345"
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("X-Request-Id", fmt.Sprintf("mtp-%s-%d", pid, index+1))
			if name == "p1" {
				request.Header.Set("X-Rust-Phase", "1")
			}
			request = request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey,
				&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}))
			recorder := httptest.NewRecorder()
			outer.ServeHTTP(recorder, request)
			wantStatus, wantBody := 200, "ordinary response\n"
			if name == "p1" || name == "p2" {
				wantStatus, wantBody = 403, "request denied\n"
			}
			// Safe mode preserves the physically committed legitimate response;
			// Framework separately verifies the native P4 rule and host outcome.
			if name == "p4" {
				wantBody = "rust-phase-4\n"
			}
			if recorder.Code != wantStatus || recorder.Body.String() != wantBody {
				t.Fatal("native authorization/observer result differs")
			}
			for key := range recorder.Header() {
				if privateHeaderKey(key, []string{provenanceHeader, responseHandleHeader}) {
					t.Fatal("private capability leaked into the public reply")
				}
			}
		})
	}
}
