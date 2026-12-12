module github.com/svanichkin/ygg

go 1.27.4

require (
	github.com/Arceliar/ironwood v0.0.0-20261023231900-0712eccbb962
	github.com/quic-go/quic-go v0.66.0
	github.com/wlynxg/anet v0.0.5
	github.com/yggdrasil-network/yggdrasil-go v0.5.15
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	gvisor.dev/gvisor v0.0.0-20261211183550-f1f2ead70338
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/Arceliar/phony v0.0.0-20220903101357-530938a4b13d // indirect
	github.com/bits-and-blooms/bitset v1.30.0 // indirect
	github.com/bits-and-blooms/bloom/v3 v3.7.2 // indirect
	github.com/coder/websocket v1.8.16 // indirect
	github.com/gologme/log v1.3.0 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/hjson/hjson-go/v4 v4.7.1 // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/exp v0.0.0-20261210151726-b1bff2ab1152 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
)

replace github.com/Arceliar/ironwood => github.com/svanichkin/ironwood v0.0.0-20261211200108-1a907d44bc41

replace golang.org/x/crypto => github.com/svanichkin/crypto v0.61.1-0.20261211210010-9c069db01a5f
