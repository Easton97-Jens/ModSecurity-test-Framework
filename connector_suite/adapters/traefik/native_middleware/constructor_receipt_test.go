package native_middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func receiptConfig() *Config {
	return &Config{EngineSocketPath: "/run/private-payload-marker.sock", Phase4Mode: "safe"}
}

func constructorReceiptPrivateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func independentConstructorSelection(t *testing.T, runID, name string, config *Config) string {
	t.Helper()
	normalized, err := normalizedConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	input := append([]byte("msconnector-native-constructor-v1\x00"+runID+"\x00"+name+"\x00"), encoded...)
	return fmt.Sprintf("%x", sha256.Sum256(input))
}

func setConstructorReceiptEnvironment(t *testing.T, runID, digest, path string) {
	t.Helper()
	t.Setenv("MSCONNECTOR_NATIVE_CONSTRUCTOR_RUN_ID", runID)
	t.Setenv("MSCONNECTOR_NATIVE_CONSTRUCTOR_SELECTION_SHA256", digest)
	t.Setenv("MSCONNECTOR_NATIVE_CONSTRUCTOR_RECEIPT_PATH", path)
}

func captureConstructor(t *testing.T, config *Config, name string) (http.Handler, error, []byte) {
	t.Helper()
	handler, constructorErr := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), config, name)
	path := os.Getenv("MSCONNECTOR_NATIVE_CONSTRUCTOR_RECEIPT_PATH")
	if constructorErr != nil || path == "" {
		return handler, constructorErr, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return handler, constructorErr, data
}

func TestConstructorReceiptBindsActualNormalizedValuesAndProcess(t *testing.T) {
	config := receiptConfig()
	config.TransactionIDHeader = "X-Private-Payload-Marker"
	config.MaxRequestChunkBytes = 8192
	name, runID := "private-name-payload-marker@file", "t07nativeH1Safe20261212"
	expected := independentConstructorSelection(t, runID, name, config)
	path := filepath.Join(constructorReceiptPrivateDir(t), "constructor.json")
	setConstructorReceiptEnvironment(t, runID, expected, path)
	handler, err, encoded := captureConstructor(t, config, name)
	if err != nil || handler == nil {
		t.Fatalf("New returned handler=%v error=%v", handler, err)
	}
	if len(encoded) > 2049 || bytes.Count(encoded, []byte("\n")) != 1 {
		t.Fatal("receipt is not one bounded JSON line")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("receipt is not a private regular file")
	}
	var got constructorReceipt
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if got.ProcessID != os.Getpid() || got.RunID != runID || got.SelectionSHA256 != expected ||
		got.MaxHeaderCount != defaultMaxHeaderCount || got.MaxRequestChunkBytes != 8192 ||
		got.Phase4Mode != "safe" || got.EngineMode != "uds" || !got.PluginValuesAttested {
		t.Fatalf("unexpected normalized receipt: %+v", got)
	}
	if got.ProviderConfigurationAttested || got.HostProtocolAttested || got.EngineRulesLoadedAttested {
		t.Fatal("constructor receipt promoted an unobserved layer")
	}
	for _, forbidden := range []string{config.EngineSocketPath, config.TransactionIDHeader, name, "payload-marker"} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatal("receipt disclosed configuration text")
		}
	}
	normalized := handler.(*Middleware).config
	actualBytes, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	if got.ConfigSHA256 != fmt.Sprintf("%x", sha256.Sum256(actualBytes)) {
		t.Fatal("receipt digest differs from the returned middleware config")
	}
}

func TestConstructorWithoutReceiptContextPreservesOrdinaryConstruction(t *testing.T) {
	setConstructorReceiptEnvironment(t, "", "", "")
	config := receiptConfig()
	config.Phase4Mode = "off"
	handler, err, encoded := captureConstructor(t, config, "ordinary")
	if err != nil || handler == nil || len(encoded) != 0 {
		t.Fatalf("ordinary constructor handler=%v error=%v output-bytes=%d", handler, err, len(encoded))
	}
}

func TestConstructorReceiptRejectsInvalidOrForeignSelection(t *testing.T) {
	config, runID, name := receiptConfig(), "t07Expected", "native@file"
	digest := independentConstructorSelection(t, runID, name, config)
	for _, test := range []struct{ label, runID, digest, name string }{
		{"missing-run", "", digest, name},
		{"missing-digest", runID, "", name},
		{"injected-run", "bad\nforged", digest, name},
		{"long-run", strings.Repeat("x", 97), digest, name},
		{"foreign-run", "t07Foreign", digest, name},
		{"foreign-name", runID, digest, "other@file"},
		{"foreign-config-digest", runID, strings.Repeat("0", 64), name},
	} {
		t.Run(test.label, func(t *testing.T) {
			path := filepath.Join(constructorReceiptPrivateDir(t), "constructor.json")
			setConstructorReceiptEnvironment(t, test.runID, test.digest, path)
			handler, err, encoded := captureConstructor(t, config, test.name)
			if err == nil || handler != nil || len(encoded) != 0 {
				t.Fatalf("foreign selection handler=%v error=%v output-bytes=%d", handler, err, len(encoded))
			}
			if strings.Contains(err.Error(), test.runID) && test.runID != "" {
				t.Fatal("error disclosed supplied run context")
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("foreign selection created a receipt")
			}
		})
	}
}

func TestConstructorReceiptRejectsMissingOrUnsafePath(t *testing.T) {
	config, runID, name := receiptConfig(), "t07Paths", "native@file"
	digest := independentConstructorSelection(t, runID, name, config)
	private := constructorReceiptPrivateDir(t)
	public := filepath.Join(private, "public")
	if err := os.Mkdir(public, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(private, "alias")
	if err := os.Symlink(private, alias); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, path string }{
		{"missing", ""},
		{"relative", "foreign-constructor.json"},
		{"unclean", private + "/../foreign-constructor.json"},
		{"overlong", "/" + strings.Repeat("x", 4096)},
		{"missing-parent", filepath.Join(private, "missing", "constructor.json")},
		{"public-parent", filepath.Join(public, "constructor.json")},
		{"linked-parent", filepath.Join(alias, "constructor.json")},
	} {
		t.Run(test.name, func(t *testing.T) {
			setConstructorReceiptEnvironment(t, runID, digest, test.path)
			handler, err, _ := captureConstructor(t, config, name)
			if err == nil || handler != nil {
				t.Fatal("unsafe receipt destination was accepted")
			}
		})
	}
	if _, err := os.Lstat(filepath.Join(private, "constructor.json")); !os.IsNotExist(err) {
		t.Fatal("linked parent redirected receipt creation")
	}
}

// NUL cannot enter os.Environ; exercise the complete internal path instead.
func TestConstructorReceiptRejectsNULPathBeforeCreation(t *testing.T) {
	config, runID, name := receiptConfig(), "t07NULPath", "native@file"
	digest := independentConstructorSelection(t, runID, name, config)
	normalized, err := normalizedConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(constructorReceiptPrivateDir(t), "bad\x00name")
	if err := writeConstructorReceipt(path, runID, digest, normalized, name, os.Getpid()); err == nil {
		t.Fatal("NUL receipt destination was accepted")
	}
}

func TestConstructorReceiptPathAloneCannotEnableEvidence(t *testing.T) {
	path := filepath.Join(constructorReceiptPrivateDir(t), "constructor.json")
	setConstructorReceiptEnvironment(t, "", "", path)
	handler, err, _ := captureConstructor(t, receiptConfig(), "native@file")
	if err == nil || handler != nil {
		t.Fatal("receipt path without launch selection was accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("path-only selection created a receipt")
	}
}

func assertConstructorDestinationRetained(t *testing.T, target, path string, original []byte, linked bool) {
	t.Helper()
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatal("existing destination bytes changed")
	}
	if !linked {
		return
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("existing symlink was replaced")
	}
}

func TestConstructorReceiptCannotOverwriteExistingLeafOrSymlink(t *testing.T) {
	config, runID, name := receiptConfig(), "t07Existing", "native@file"
	digest := independentConstructorSelection(t, runID, name, config)
	for _, linked := range []bool{false, true} {
		t.Run(fmt.Sprint(linked), func(t *testing.T) {
			dir := constructorReceiptPrivateDir(t)
			target := filepath.Join(dir, "original")
			original := []byte("retained-private-file")
			if err := os.WriteFile(target, original, 0600); err != nil {
				t.Fatal(err)
			}
			path := target
			if linked {
				path = filepath.Join(dir, "constructor.json")
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			setConstructorReceiptEnvironment(t, runID, digest, path)
			handler, err, _ := captureConstructor(t, config, name)
			if err == nil || handler != nil {
				t.Fatal("existing destination was accepted")
			}
			assertConstructorDestinationRetained(t, target, path, original, linked)
		})
	}
}

func TestConstructorFailureCannotEmitSuccessReceipt(t *testing.T) {
	config, runID, name := receiptConfig(), "t07Invalid", "native@file"
	digest := independentConstructorSelection(t, runID, name, config)
	path := filepath.Join(constructorReceiptPrivateDir(t), "constructor.json")
	setConstructorReceiptEnvironment(t, runID, digest, path)
	config.MaxHeaderCount = -1
	handler, err, encoded := captureConstructor(t, config, name)
	if err == nil || handler != nil || len(encoded) != 0 {
		t.Fatal("failed normalization emitted a constructor receipt")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("failed construction created a receipt")
	}
}

type failingConstructorReceiptFile struct {
	mode   string
	closed int
	synced int
}

func (file *failingConstructorReceiptFile) Write(data []byte) (int, error) {
	switch file.mode {
	case "short":
		return len(data) - 1, nil
	case "write":
		return 0, errors.New("private writer failure detail")
	default:
		return len(data), nil
	}
}
func (file *failingConstructorReceiptFile) Sync() error {
	file.synced++
	if file.mode == "sync" {
		return errors.New("private sync failure detail")
	}
	return nil
}
func (file *failingConstructorReceiptFile) Close() error {
	file.closed++
	if file.mode == "close" {
		return errors.New("private close failure detail")
	}
	return nil
}

func TestConstructorReceiptWriteSyncCloseFailureRemainsFailure(t *testing.T) {
	for _, mode := range []string{"short", "write", "sync", "close"} {
		t.Run(mode, func(t *testing.T) {
			file := &failingConstructorReceiptFile{mode: mode}
			err := commitConstructorReceipt(file, []byte("{}\n"))
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("receipt persistence failure was accepted or disclosed")
			}
			if file.closed != 1 {
				t.Fatal("receipt failure did not close its file")
			}
			wantSync := 1
			if mode == "short" || mode == "write" {
				wantSync = 0
			}
			if file.synced != wantSync {
				t.Fatal("receipt sync did not follow a complete successful write")
			}
		})
	}
}

// This constant vector is shared with the independent Framework producer.
func TestConstructorReceiptSelectionMatchesIndependentGoldenVector(t *testing.T) {
	config := CreateConfig()
	config.Phase4Mode = "safe"
	config.EngineSocketPath = "/private/engine.sock"
	const runID = "r1af40195f5adefc0a19a08f5f9dda303b934c7e22910c2bb22e535c18b02c92b"
	const selection = "02781fa677c7a5b04c3d033003b08b18129ffd3465aadc91ae04f1b3ce829128"
	const configHash = "4e37e33ffb8680cbe221a2566ac008f8e38bb5e90ee98129d5d05a890fd938d9"
	const expectedJSON = `{"maxHeaderCount":128,"maxHeaderBytes":65536,"maxRequestChunkBytes":32768,"requestBodyIdleTimeoutMillis":1000,"maxResponseChunkBytes":32768,"transactionIDHeader":"X-Request-Id","engineMode":"uds","phase4Mode":"safe","engineSocketPath":"/private/engine.sock"}`
	path := filepath.Join(constructorReceiptPrivateDir(t), "constructor.json")
	setConstructorReceiptEnvironment(t, runID, selection, path)
	handler, err, encoded := captureConstructor(t, config, "native@file")
	if err != nil || handler == nil {
		t.Fatalf("golden constructor failed: %v", err)
	}
	observedConfig, err := json.Marshal(handler.(*Middleware).config)
	if err != nil || string(observedConfig) != expectedJSON {
		t.Fatal("actual normalized Go configuration differs from the independent vector")
	}
	var got constructorReceipt
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if got.ConfigSHA256 != configHash || got.SelectionSHA256 != selection {
		t.Fatal("actual constructor receipt differs from the independent digest vector")
	}
}
