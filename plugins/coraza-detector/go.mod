module github.com/ayege/cigua/plugins/coraza-detector

go 1.27.0

toolchain go1.27.5

require (
	github.com/ayege/cigua v0.0.0
	github.com/corazawaf/coraza-coreruleset/coraza/v3 v3.8.1
	github.com/corazawaf/coraza-coreruleset/crs/v4 v4.31.0
	github.com/corazawaf/coraza/v3 v3.8.1
	github.com/jcchavezs/mergefs v0.1.1
	google.golang.org/grpc v1.86.0
)

require (
	github.com/corazawaf/libinjection-go v0.3.7 // indirect; floor for GHSA-974q-67pr-5pc2 and GHSA-3xx6-w25q-cx8h, Coraza v3.8.1 asks for v0.3.3 (B201)
	github.com/goccy/go-json v0.11.2 // indirect
	github.com/goccy/go-yaml v1.19.2 // indirect
	github.com/gotnospirit/makeplural v0.0.0-20180622080156-a5f48d94d976 // indirect
	github.com/gotnospirit/messageformat v0.0.0-20221001023931-dfe49f1eb092 // indirect
	github.com/kaptinlin/go-i18n v0.1.4 // indirect
	github.com/kaptinlin/jsonschema v0.4.6 // indirect
	github.com/magefile/mage v1.17.0 // indirect
	github.com/petar-dambovaliev/aho-corasick v0.0.0-20250424160509-463d218d4745 // indirect
	github.com/tidwall/gjson v1.18.0 // indirect
	github.com/tidwall/match v1.1.1 // indirect
	github.com/tidwall/pretty v1.2.1 // indirect
	github.com/valllabh/ocsf-schema-golang v1.0.3 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260928230214-8a89bd6388cc // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	rsc.io/binaryregexp v0.2.0 // indirect
)

replace github.com/ayege/cigua => ../..
