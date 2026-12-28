# AGENTS.md

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). Written from main @ 0b81449 and its code graph. -->

- **Purpose:** a Go module (`github.com/agile-crypto/zitadel-grpc-auth`) that adds Zitadel opaque-token introspection and per-method policies to gRPC servers, a token-attaching gRPC client, and an `admin` package that provisions Zitadel. `citius-server` uses it for authentication and authorization.
- **Layout:**
  - `*.go` at the root (package `auth`) - `Claims`, `PolicyFunc`, `All`/`Any`, `AuthorizeGlobPattern[Strict]`, typed errors, `RedactToken`.
  - `server/` - `server.New`: unary and stream interceptors, the `Introspector` interface with SDK and HTTP implementations, the introspection cache.
  - `client/` - dial options that fetch and attach a bearer token.
  - `admin/` - Zitadel bootstrap, machine and human onboarding, the PKCE web application, drift checks.
  - `internal/bearer/` - bearer header parsing.
  - `examples/greeter/` - an example service and an in-process end-to-end test with a fake introspector.
  - `scripts/` - a Docker Compose Zitadel stack (`bootstrap-zitadel.sh up|down|reset`) and `setup-sdk/`, a separate Go module that provisions it.
- **Build and test:** there is no CI workflow, Makefile or golangci-lint config. Run `go build ./...`, `go vet ./...` and `go test ./...` with Go from `go.mod` (1.25.0). No cgo. The live Zitadel tests need `go test -tags integration ./admin/...` and a running stack (Docker, `jq`, `curl`; see `scripts/README.md`).
- **Uses / used by:** no agile-crypto dependencies (`go.mod`). Used by `citius-server` `internal/auth` (`citius-server/internal/auth/build.go:6`), which pins v0.1.0; this commit is tag v0.2.1.
- **Pitfalls:**
  - A method that is not in `Config.Policies` and not in `PublicMethods` is denied (`server/interceptor.go:72-74`). A method registered with an empty or all-nil policy list is allowed for any valid token (`server/interceptor.go:77-86`).
  - `AuthorizeGlobPattern` allows everything when the allow list is empty (`policy.go:85,104`). Use `AuthorizeGlobPatternStrict` (`policy.go:128`) when the list comes from a token claim.
  - Setting `server.Config.HTTPClient` switches from the SDK introspector to the HTTP one (`server/server.go:247-250`).
  - The README "Caching" section says transport errors are not cached, but they are cached for 1 second (`server/cache.go:140`). Trust the code.
  - `go test ./...` runs neither the live tests (`//go:build integration`, `admin/human_integration_test.go:1`; they also skip without `ZITADEL_ADMIN_PAT`, `ZITADEL_DOMAIN`, `ZITADEL_PORT`, `:260-264`) nor `scripts/setup-sdk/` (its own `go.mod`).
- **Ask the graph:**
  - `graphify explain "Introspector"` - the interface, its two constructors, the cache and the enforcer that use it.
  - `graphify query "how does the server interceptor introspect a bearer token and apply policies" --budget 1500`
  - The call `intr.Introspect(ctx, token)` (`server/cache.go:163`) goes through the interface and has no edge to an implementation. Grep for `Introspect(` to find them.
  - `graphify-out/` is not in `.gitignore`; never commit it.
