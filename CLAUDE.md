# Twingate Gateway - AI Development Guide

## Project Overview

Zero-trust access gateway bridging Twingate with L7 resources such as Kubernetes API servers, HTTP services, and SSH servers. Authentication uses JWT + Proof-of-Possession.

- **License**: MPL-2.0
- **Repository**: <https://github.com/Twingate/gateway>
- **Language**: Go 1.27.5
- **Build**: goreleaser, Docker buildx, kind (testing)
- **Linting**: golangci-lint v2.15.0
- **Testing**: testify, helm-unittest

**Key Features**: TLS 1.3 mutual auth, K8s user impersonation, SSH certificate-based access, session recording, Prometheus metrics

**Core Dependencies**: k8s.io/client-go, golang.org/x/crypto/ssh, github.com/golang-jwt/jwt, go.uber.org/zap, prometheus/client_golang

## Architecture

### Startup Flow

```text
main.go → cmd/start.go → proxy.NewProxy() → proxy.Start()
  ├─> frontend.NewListener() (TLS + CONNECT auth, then dispatch by GAT resource type)
  ├─> one frontend.ProtocolListener per enabled backend, served by that backend
  │     e.g. kubernetes.NewHandler() wrapped in httpproxy.NewProxy(), ssh.NewProxy()
  └─> metrics.Start() (Prometheus)
```

`proxy.NewProxy()` constructs only the backends enabled in config; `proxy.Start()` runs them under one errgroup.

### Core Components

**`internal/proxy/proxy.go`** - Central orchestrator using errgroup for lifecycle management

**`internal/frontend/`** - Accepts client connections and hands authenticated connections to backends:

- `listener.go`: TLS termination of the CONNECT leg; routes each authenticated connection to a backend by the GAT resource type
- `connect.go`: Validates CONNECT + JWT + Proof-of-Possession (client signs the TLS EKM; verified against the public key in the GAT)
- `conn.go`: `ProxyConn`, the authenticated connection (claims, upstream host) that backends receive
- `cert/`: Server certificate sourcing (files, local issuer, Vault, GCP Private CA) with hot reload

**`internal/token/`** - GAT (Gateway Access Token) parsing:

- Parses and verifies the JWT against Twingate's JWKS
- Defines and validates GAT claims (user, resource, upstream, client public key)

**`internal/backend/`** - One package per application protocol, each proxying an authenticated connection to its upstream:

- `httpproxy/`: Shared reverse-proxy core for the HTTP backends: TLS with the protocol client when the GAT requires it, HTTP/2 for TLS clients and h2c (prior knowledge) for plaintext clients, 421 to an HTTP/1.1 or HTTP/2 request whose hostname does not resolve to the connection's upstream host, audit middleware
- `kubernetes/`: Kubernetes API proxy
- `webapp/`: HTTP web app proxy with templated header rewriting
- `ssh/`: SSH proxy

**`internal/backend/kubernetes/`** - Kubernetes proxy:

- Reverse proxy to K8s API with user impersonation headers
- Multiple upstreams (in-cluster or external with custom tokens)
- WebSocket support for kubectl exec/logs

**`internal/backend/webapp/`** - Web app proxy:

- Reverse proxy to an HTTP upstream; scheme and address come from the GAT's upstream metadata
- Request headers rewritten from templates with GAT variables (JWT, username, groups, client geo)
- Strips client identity headers (`X-Real-IP`, `X-Forwarded-*`) so the client cannot spoof them

**`internal/backend/ssh/`** - SSH proxy:

- SSH server with CA-signed certificates (local/Vault)
- Local CA private key hot-reloads on file change (`key_reloader.go`)
- Bidirectional channel forwarding to upstreams
- Host certs (gateway→client) + User certs (gateway→upstream)

### Security Model

**Zero-Trust**: No stored credentials, per-connection JWT validation, TLS 1.3 mutual auth

**Token Validation Flow**:

1. Client sends CONNECT with `Proxy-Authorization: Bearer <JWT>` + `X-Token-Signature: <ECDSA_sig(TLS_EKM)>`
2. Gateway validates JWT signature via JWKS
3. Gateway verifies PoP signature using client public key from JWT
4. Gateway checks requested address matches token resource
5. Connection allowed, user identity extracted

**K8s Security**: Gateway uses impersonation headers (`Impersonate-User`, `Impersonate-Group`). K8s RBAC enforced at API server level. Gateway service account only needs impersonation permission.

**SSH Security**: Certificate-based auth. CA options: local (file) or Vault (production); one is required. Separate CAs supported for gateway-host, gateway-user, and upstream verification.

**Key Defaults**: Keys generated without an explicit type or size are at least ECDSA P-384 or RSA 3072, the CNSA 1.0 interim sizes (NSA advisory PP-26-4956). Never lower a default below these. The Helm self-signed CA and leaf use RSA 4096 because Sprig's `genPrivateKey` has no size parameter.

## Directory Structure

```text
.
├── cmd/                    # CLI (Cobra)
├── internal/
│   ├── config/             # YAML config + validation
│   ├── proxy/              # Orchestrator wiring frontend to backends
│   ├── frontend/           # TLS termination, CONNECT auth, dispatch to backends
│   │   └── cert/           # Server certificate sourcing
│   ├── backend/            # One package per application protocol
│   │   ├── httpproxy/      # Shared HTTP reverse-proxy core
│   │   ├── kubernetes/     # K8s API proxy
│   │   ├── webapp/         # Web app proxy
│   │   └── ssh/            # SSH proxy
│   ├── token/              # GAT (JWT) parsing and claims
│   ├── sessionrecorder/    # Asciicast terminal session recording
│   ├── metrics/            # Prometheus
│   ├── vault/              # Vault client
│   └── util/               # Helpers that import nothing else under internal/ (enforced by depguard)
├── deploy/gateway/         # Helm chart
├── docs/                   # Generated configuration reference
├── tools/                  # Developer programs, not shipped
│   ├── docgen/             # Generates docs/config.reference.yaml
│   └── local/              # Local development environment
├── test/
│   ├── integration/        # Kind cluster tests
│   ├── e2e/                # End-to-end tests
│   └── data/               # Test fixtures
├── .github/workflows/      # CI/CD
├── main.go
├── Makefile
├── .goreleaser.yaml
├── .golangci.yml
└── go.mod
```

## Development Workflows

### Setup

```bash
asdf install golang 1.27.5
```

Versions tracked in `.tool-versions`.

### Commands

| Task | Command |
|------|---------|
| Build | `make build` |
| Test (Unit) | `make test` |
| Test (Integration) | `make test-integration` |
| Test (E2E) | `make test-e2e` |
| Test (Helm) | `make test-helm` |
| Lint Go | `make lint` |
| Lint Dockerfile | `make lint-dockerfile` |
| Lint Markdown | `make lint-markdown` |
| Generate Config Reference | `make generate-docs` |
| Version | `make version` |
| Cut Dev Release | `make cut-release-dev` |
| Cut Prod Release | `make cut-release-prod` |

### Before Committing

**IMPORTANT**: Run appropriate checks:

- **Go code** (`.go`): `make lint && make test`
- **Dockerfiles**: `make lint-dockerfile`
- **Markdown** (`*.md`): `make lint-markdown`
- **Helm charts**: `make test-helm`
- **Config structs** (`internal/config/config.go`): `make generate-docs`

**Full suite**: `make lint && make lint-dockerfile && make lint-markdown && make test && make test-integration && make test-helm`

### Testing

- **Unit**: `./cmd/...`, `./internal/...` - table-driven tests with testify
- **Integration**: `./test/integration/...` - requires kind cluster, tests full flows
- **E2E**: `./test/e2e/...` - full deployment scenario
  - **Prerequisite**: Caddy must be running (`caddy run` or `caddy start`)
  - Acts as reverse proxy for `acme.test` domain to simulate Twingate controller
- **Helm**: `deploy/gateway/tests/...` - snapshot tests

### Release Process

From `master` branch only:

- Dev: `make cut-release-dev` → `v1.2.3-dev-abc1234-20260101120000` (short SHA, then UTC build time)
- Prod: `make cut-release-prod` → `v1.2.4`

Uses `svu` for version calculation based on conventional commits.

### CI/CD

Pipeline (`.github/workflows/ci.yaml`):

1. Lint (Go, Dockerfile, Markdown)
2. Unit tests + coverage
3. Integration tests (kind cluster)
4. Helm tests
5. E2E tests
6. CodeCov upload (unit and integration coverage with flags)

On tag: goreleaser builds multi-arch images (amd64/arm64) → Docker Hub

## Code Patterns

### Organization

- Internal packages only (`internal/` not importable)
- Package names: lowercase singular (`proxy`, not `proxies`)
- Interfaces in consumer packages
- Dependency injection via constructors (`NewXxx()`)
- util/ packages import nothing else under internal/ (enforced by depguard)

### Error Handling

```go
var ErrRequired = errors.New("required field is missing")  // Sentinel errors
return fmt.Errorf("context: %w", err)  // Error wrapping
```

### Configuration

- YAML via `config.Load(path)` in `internal/config/config.go`
- `Validate()` methods on all config structs
- Defaults in `newDefaultConfig()`
- Pointers for optional fields (`*KubernetesConfig`)

### Testing

```go
tests := []struct {
    name    string
    input   string
    want    string
    wantErr error
}{ /* cases */ }
```

Use `testify/assert` for assertions (keep going). Use `testify/require` only for preconditions where continuing would panic or be meaningless. Write mocks with `testify/mock`.

### Linting

Config: `.golangci.yml`

- All linters enabled except: cyclop, dupl, exhaustruct, funlen, varnamelen, wrapcheck
- Revive all rules except: cognitive-complexity, function-length, flag-parameter
- MPL-2.0 copyright header required
- Import ordering via gci

### Commits

Conventional commits: `feat:`, `fix:`, `chore:`, `docs:`, `test:`, `refactor:`, `perf:`, `ci:`

## Critical Files

| Purpose | Path |
|---------|------|
| Entry Point | `main.go` |
| Start Command | `cmd/start.go` |
| Orchestrator | `internal/proxy/proxy.go` |
| Config | `internal/config/config.go` |
| Auth | `internal/frontend/connect.go` |
| Listener | `internal/frontend/listener.go` |
| JWT | `internal/token/parser.go` |
| HTTP Proxy Core | `internal/backend/httpproxy/proxy.go` |
| K8s Proxy | `internal/backend/kubernetes/handler.go` |
| Web App Proxy | `internal/backend/webapp/handler.go` |
| SSH Proxy | `internal/backend/ssh/proxy.go` |
| Helm | `deploy/gateway/` |

All paths relative to project root.

## Deployment

### Helm Chart (`deploy/gateway/`)

Resources: Deployment, Service, ServiceAccount, ClusterRole/Binding, Secret (TLS/SSH), ConfigMap

**HA Setup**: 3+ replicas with pod anti-affinity

**Monitoring**: Prometheus metrics at `:9090/metrics`

- `gateway_connections_total`: Connection counts by protocol/status
- `gateway_http_requests_total`: Request counts by upstream/method/status
- `gateway_http_request_duration_seconds`: Request latency
- `gateway_session_recordings_total`: Recording counts

**Secrets**: TLS cert/key, SSH CA key (local CA mode), Vault AppRole SecretID, upstream K8s tokens, PostgreSQL credential passwords and client certificates

## Troubleshooting

### Common Issues

**401 Unauthorized**:

- Token expired (check `exp` claim: `echo "<token>" | cut -d. -f2 | base64 -d | jq .`)
- JWKS endpoint unreachable
- PoP signature mismatch (ensure TLS 1.3)

**403 Forbidden (K8s)**:

- Gateway SA lacks impersonation: `kubectl auth can-i impersonate user/<email> --as=system:serviceaccount:<ns>:gateway`
- User has no RBAC bindings: `kubectl auth can-i get pods --as=<email>`

**SSH Connection Fails**:

- Certificate validation failure
- Upstream unreachable: `kubectl exec -it deployment/gateway -- nc -zv upstream.example.com 22`
- CA config mismatch (check Vault mount/role)

**Performance Issues**:

- Check resources: `kubectl top pod -l app=gateway`
- Check metrics: `curl http://localhost:9090/metrics | grep gateway_connections_active`
- Scale replicas or increase resource limits

### Debug Commands

```bash
export LOG_LEVEL=debug                                    # Enable debug logs
go test -v ./internal/proxy -run TestProxyStart          # Run specific test
go test -race ./...                                        # Race detector
```

## Notes for AI Assistants

1. **Use relative paths**: All paths relative to project root (e.g., `./internal/proxy/proxy.go`)
2. **Security critical**: Never bypass auth, token validation, or cert verification
3. **Run checks before committing**: See "Before Committing" section
4. **Update tests**: Add/update tests for any code changes
5. **Document config changes**: Update Helm values, `docs/config.reference.yaml` (`make generate-docs`) and this guide
6. **Backwards compatibility**: Avoid breaking config schema or API changes
7. **Conventional commits**: Required for automated versioning
8. **Multi-protocol**: Changes may affect multiple backends
9. **Security review**: Auth/authz changes require careful review
10. **Follow patterns**: Table-driven tests, sentinel errors, struct validation
11. **PR Creation**: Titles must follow conventional commits (feat:, fix:, chore:, etc.). Descriptions should follow `.github/pull_request_template.md` structure (Related Tickets, Changes, Notes)
