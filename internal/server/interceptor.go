package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/time/rate"

	signerv1connect "github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/auth"
)

// Logger is the subset of github.com/dv-net/mx/logger used here.
type Logger interface {
	Debugw(msg string, keysAndValues ...any)
	Infow(msg string, keysAndValues ...any)
	Warnw(msg string, keysAndValues ...any)
	Errorw(msg string, keysAndValues ...any)
}

// authInterceptor enforces (signer.v1.allowed_roles) per method (fail closed:
// a method without the option is denied), applies the per-client rate limit
// and logs every call. Request and response bodies are never logged.
type authInterceptor struct {
	log Logger
	rps int

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

func newAuthInterceptor(log Logger, rps int) *authInterceptor {
	return &authInterceptor{log: log, rps: rps, limiters: map[string]*rate.Limiter{}}
}

func (a *authInterceptor) limiter(name string) *rate.Limiter {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, ok := a.limiters[name]
	if !ok {
		l = rate.NewLimiter(rate.Limit(a.rps), a.rps)
		a.limiters[name] = l
	}
	return l
}

func (a *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		procedure := req.Spec().Procedure
		start := time.Now()

		p, ok := PeerFrom(ctx)
		if !ok {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
		}
		if !slices.Contains(auth.AllowedRoles(procedure), p.Role) {
			a.log.Warnw("rpc denied", "method", procedure, "client", p.Name, "transport", p.Transport, "role", p.Role.String())
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("method not allowed for this client"))
		}
		if !a.limiter(p.Name).Allow() {
			return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("rate limit exceeded"))
		}

		resp, err := next(ctx, req)

		kv := []any{"method", procedure, "client", p.Name, "transport", p.Transport, "code", codeOf(err), "duration", time.Since(start)}
		switch {
		case err != nil && connect.CodeOf(err) == connect.CodeInternal:
			a.log.Errorw("rpc", append(kv, "error", err)...)
		case procedure == signerv1connect.SignerServiceStatusProcedure:
			a.log.Debugw("rpc", kv...) // polled often
		default:
			a.log.Infow("rpc", kv...)
		}
		return resp, err
	}
}

func (a *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// No streaming RPCs exist; deny instead of passing through unchecked.
func (a *authInterceptor) WrapStreamingHandler(connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(context.Context, connect.StreamingHandlerConn) error {
		return connect.NewError(connect.CodeUnimplemented, errors.New("streaming is not supported"))
	}
}

func codeOf(err error) string {
	if err == nil {
		return "ok"
	}
	return connect.CodeOf(err).String()
}

// Only binary protobuf over POST: no JSON codec (the plan keeps the attack
// surface of the parser to one codec) and no Connect GET requests.
var allowedContentTypes = []string{
	"application/proto",
	"application/grpc",
	"application/grpc+proto",
	"application/connect+proto",
}

func protoOnly(maxBytes int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
		if !slices.Contains(allowedContentTypes, strings.TrimSpace(strings.ToLower(ct))) {
			http.Error(w, "only binary protobuf is accepted", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}
