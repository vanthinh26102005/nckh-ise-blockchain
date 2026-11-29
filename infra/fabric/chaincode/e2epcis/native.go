package main

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/hyperledger/fabric-chaincode-go/shim"
)

// Native mode is explicit so the existing Docker chaincode entrypoint is preserved.
func nativeServer(chaincode shim.Chaincode) (*shim.ChaincodeServer, error) {
	address, id := os.Getenv("CHAINCODE_SERVER_ADDRESS"), os.Getenv("CHAINCODE_ID")
	certPath, keyPath := os.Getenv("CHAINCODE_TLS_CERT"), os.Getenv("CHAINCODE_TLS_KEY")
	if address == "" && id == "" && certPath == "" && keyPath == "" {
		return nil, nil
	}
	if address == "" || id == "" || certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("native chaincode requires address, ID, TLS certificate and key")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid native chaincode address: %w", err)
	}
	number, err := strconv.Atoi(port)
	ip := net.ParseIP(host)
	if err != nil || number < 1024 || number > 65535 || ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("native chaincode must bind a loopback address and unprivileged port")
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read chaincode TLS certificate: %w", err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read chaincode TLS key: %w", err)
	}
	return &shim.ChaincodeServer{CCID: id, Address: address, CC: chaincode,
		TLSProps: shim.TLSProperties{Disabled: false, Cert: cert, Key: key}}, nil
}
