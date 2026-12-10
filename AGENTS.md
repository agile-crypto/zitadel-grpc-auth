# zitadel-grpc-auth

## About this repo

<!-- Owned by people. Agents propose changes by pull request (factory-knowledge skill). -->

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
- **Uses / used by:** no agile-crypto dependencies (`go.mod`). Used by `citius-server` `internal/auth` (`internal/auth/build.go:6` there), which pins v0.1.0; this commit is tag v0.2.1.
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

<!-- factory-console:skills -->
## Project knowledge

- Design goals of Citius-Agent-Project: [citius-plans/DESIGN_GOALS.md](https://github.com/agile-crypto/citius-plans/blob/HEAD/DESIGN_GOALS.md). Read them before you plan, spec or review a change.
- This repo in Citius-Agent-Project: Zitadel authentication and authorization for gRPC services.. Used by `citius-server`.
- People own the "About this repo" section of this file, outside these markers: purpose, layout, build and test, pitfalls.
- Find your way with the code graph before grepping: `graphify update .`, then `graphify query "..."` (`code-graph` skill). `graphify-out/` is local: never commit it.
- Learned something that will still be true next month? Propose it by a small docs-only pull request: facts about this repo go in "About this repo" (outside these markers, which the console rewrites), goals and decisions in the design goals file. Agent memory holds only short working notes.

## Skills

People and agents working here use these skills, kept in `.agents/skills/`. The factory console
installs and updates them from the project's catalog by pull request; change them there, not in this repo.

- `code-graph`: Use before grepping or reading many files in a repo: build or refresh the repo's graphify knowledge graph and ask it where something is defined, who calls it, what a change affects and how a flow runs; then read only what it points to.
- `factory-knowledge`: Use at the start of every card and whenever you are unsure what a project wants: where the project's design goals, each repo's facts and rules, the card's own history and your notes live, which one wins, and how to change what agents know (by pull request, never by memory).
<!-- /factory-console:skills -->
