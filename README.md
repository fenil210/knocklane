# Knocklane

Knocklane is a permission layer for connecting personal agents. A contact can ask whether you're available without reading your calendar. Booking a meeting requires a separate approval for that exact operation.

This repository currently contains the authorization core, not a network service. It does not listen on a port, connect accounts, or disclose data. See [the design and release gates](docs/architecture.md).

## Test

Requires Go 1.26 or newer. The current module has no external dependencies.

```sh
go vet ./...
go test -race ./...
go test ./internal/policy -run '^$' -bench . -benchmem
```
