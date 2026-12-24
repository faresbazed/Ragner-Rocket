module github.com/faresbazed/Ragner-Rocket/android/bridge

go 1.26.3

require (
	github.com/faresbazed/Ragner-Rocket v0.0.0
	github.com/faresbazed/Ragner-Rocket/android/tunnel v0.0.0
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/gorilla/websocket v1.5.3 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	gvisor.dev/gvisor v0.0.0-20260701204157-69c2d17aea96 // indirect
)

replace github.com/faresbazed/Ragner-Rocket => ../..

replace github.com/faresbazed/Ragner-Rocket/android/tunnel => ../tunnel
