package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeServerLeavesDefaultStartupUnchanged(t *testing.T) {
	for _, key := range []string{"CHAINCODE_SERVER_ADDRESS", "CHAINCODE_ID", "CHAINCODE_TLS_CERT", "CHAINCODE_TLS_KEY"} {
		t.Setenv(key, "")
	}
	server, err := nativeServer(nil)
	if err != nil || server != nil {
		t.Fatalf("default startup changed: %v", err)
	}
	t.Setenv("CHAINCODE_ID", "orphan-id")
	if _, err := nativeServer(nil); err == nil {
		t.Fatal("partial native configuration accepted")
	}
}

func TestNativeServerRequiresLoopbackAndTLS(t *testing.T) {
	t.Setenv("CHAINCODE_SERVER_ADDRESS", "127.0.0.1:17052")
	t.Setenv("CHAINCODE_ID", "test:package")
	t.Setenv("CHAINCODE_TLS_CERT", "")
	t.Setenv("CHAINCODE_TLS_KEY", "")
	if _, err := nativeServer(nil); err == nil {
		t.Fatal("missing TLS accepted")
	}
	dir := t.TempDir()
	for _, key := range []string{"CHAINCODE_TLS_CERT", "CHAINCODE_TLS_KEY"} {
		path := filepath.Join(dir, key)
		if err := os.WriteFile(path, []byte(key), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(key, path)
	}
	server, err := nativeServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.CCID != "test:package" || server.Address != "127.0.0.1:17052" || server.TLSProps.Disabled || string(server.TLSProps.Cert) != "CHAINCODE_TLS_CERT" {
		t.Fatal("native server lost its ID, endpoint or TLS settings")
	}
	t.Setenv("CHAINCODE_SERVER_ADDRESS", "0.0.0.0:17052")
	if _, err := nativeServer(nil); err == nil {
		t.Fatal("public bind accepted")
	}
}
