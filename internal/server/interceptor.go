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
	"github.com/dv-net/mx/logger"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	signerv1connect "github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/auth"
)

// authInterceptor enforces (signer.v1.allowed_roles) per method (fail closed:
// a method without the option is denied), applies the per-client rate limit
// and logs every call. Request and response bodies are never logged.
// Auditor stores audit entries (internal/audit.Log).
type Auditor interface {
	Append(e audit.Entry) (audit.Entry, error)
}

type authInterceptor struct {
	log   logger.Logger
	audit Auditor
	rps   int

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

func newAuthInterceptor(log logger.Logger, a Auditor, rps int) *authInterceptor {
	return &authInterceptor{log: log, audit: a, rps: rps, limiters: map[string]*rate.Limiter{}}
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
			err := connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			_ = a.record(req, Peer{}, start, nil, err) // the call is refused anyway; a write failure is logged
			return nil, err
		}
		// admin exists only on the unix socket, even if a role mapping goes wrong
		if p.Role == signerv1.Role_ROLE_ADMIN && p.Transport != transportUnix {
			err := connect.NewError(connect.CodePermissionDenied, errors.New("admin is allowed only on the admin socket"))
			_ = a.record(req, p, start, nil, err) // the call is refused anyway; a write failure is logged
			return nil, err
		}
		if !slices.Contains(auth.AllowedRoles(procedure), p.Role) {
			err := connect.NewError(connect.CodePermissionDenied, errors.New("method not allowed for this client"))
			_ = a.record(req, p, start, nil, err) // the call is refused anyway; a write failure is logged
			return nil, err
		}
		if !a.limiter(p.Name).Allow() {
			// Not audited: recording every rejected request would let a flood fill the disk.
			return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("rate limit exceeded"))
		}

		ctx, col := audit.WithCollector(ctx)
		resp, err := next(ctx, req)

		if procedure == signerv1connect.SignerServiceStatusProcedure {
			a.log.Debugw("rpc", "method", procedure, "client", p.Name, "code", codeOf(err)) // polled often, not audited
			return resp, err
		}

		if aerr := a.record(req, p, start, col.Fields(), err); aerr != nil &&
			err == nil && req.Spec().IdempotencyLevel != connect.IdempotencyNoSideEffects {
			// Fail closed: a signature or a state change without an audit record is not returned.
			return nil, connect.NewError(connect.CodeInternal, errors.New("audit log unavailable"))
		}
		return resp, err
	}
}

// record writes the audit entry of one call and mirrors it to the regular log.
func (a *authInterceptor) record(req connect.AnyRequest, p Peer, start time.Time, details map[string]string, callErr error) error {
	e := audit.Entry{
		Method:     req.Spec().Procedure,
		Client:     p.Name,
		Transport:  p.Transport,
		Role:       p.Role.String(),
		Code:       codeOf(callErr),
		DurationMS: time.Since(start).Milliseconds(),
		Fields:     map[string]string{},
	}
	if m, ok := req.Any().(proto.Message); ok {
		requestFields(m.ProtoReflect(), &e)
	}
	for k, v := range details {
		e.Fields[k] = v
	}
	if callErr != nil {
		var ce *connect.Error
		if errors.As(callErr, &ce) {
			e.Fields["error"] = ce.Message()
			for _, d := range ce.Details() {
				if v, err := d.Value(); err == nil {
					if pv, ok := v.(*signerv1.PolicyViolation); ok {
						e.Fields["rule"] = pv.Rule
					}
				}
			}
		}
	}
	if len(e.Fields) == 0 {
		e.Fields = nil
	}

	if _, err := a.audit.Append(e); err != nil {
		kv := []any{"method", e.Method, "client", e.Client, "code", e.Code, "audit_error", err}
		if e.KeyID != "" {
			kv = append(kv, "key_id", e.KeyID)
		}
		a.log.Errorw("audit entry not written", kv...)
		return err
	}
	if callErr != nil && connect.CodeOf(callErr) == connect.CodeInternal {
		// The cause stays out of the audit entry (it may quote internals); it goes to the regular log.
		a.log.Errorw("rpc internal error", "method", e.Method, "client", e.Client, "error", callErr)
	}
	return nil
}

// requestFields copies a fixed list of non-secret request fields into the
// entry. Nothing else of the request body is ever recorded.
func requestFields(m protoreflect.Message, e *audit.Entry) {
	fields := m.Descriptor().Fields()
	get := func(msg protoreflect.Message, name string) (protoreflect.Value, protoreflect.FieldDescriptor, bool) {
		fd := msg.Descriptor().Fields().ByName(protoreflect.Name(name))
		if fd == nil || fd.IsList() || fd.IsMap() || !msg.Has(fd) {
			return protoreflect.Value{}, nil, false
		}
		return msg.Get(fd), fd, true
	}

	if v, _, ok := get(m, "key_id"); ok {
		e.KeyID = v.String()
	}
	if v, _, ok := get(m, "request_id"); ok {
		e.RequestID = v.String()
	}
	if fd := fields.ByName("ctx"); fd != nil && fd.Kind() == protoreflect.MessageKind && m.Has(fd) {
		c := m.Get(fd).Message()
		if v, _, ok := get(c, "key_id"); ok {
			e.KeyID = v.String()
		}
		if v, _, ok := get(c, "request_id"); ok {
			e.RequestID = v.String()
		}
		if v, fd, ok := get(c, "purpose"); ok {
			e.Fields["purpose"] = enumName(fd, v)
		}
		if _, _, ok := get(c, "cold_list"); ok {
			e.Fields["cold_list_presented"] = "true"
		}
	}
	for _, name := range []string{"chain", "chain_id", "evm_chain_id", "sequence", "owner_ref", "idempotency_key"} {
		v, fd, ok := get(m, name)
		if !ok {
			continue
		}
		if fd.Kind() == protoreflect.EnumKind {
			e.Fields[name] = enumName(fd, v)
		} else {
			e.Fields[name] = v.String()
		}
	}
}

func enumName(fd protoreflect.FieldDescriptor, v protoreflect.Value) string {
	if ev := fd.Enum().Values().ByNumber(v.Enum()); ev != nil {
		return string(ev.Name())
	}
	return v.String()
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

// adminNotRouted answers AdminService paths on TCP: the service is not served there, the
// attempt is audited (a pinned client probing admin methods is worth seeing) and gets 404.
func (a *authInterceptor) adminNotRouted() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PeerFrom(r.Context())
		// a flood is not audited, as for other rate limited calls
		if a.limiter(p.Name).Allow() {
			e := audit.Entry{
				Method: r.URL.Path, Client: p.Name, Transport: p.Transport, Role: p.Role.String(),
				Code:   "not_found",
				Fields: map[string]string{"error": "admin is served only on the admin socket"},
			}
			if _, err := a.audit.Append(e); err != nil {
				a.log.Errorw("audit entry not written", "method", e.Method, "client", e.Client, "code", e.Code, "audit_error", err)
			}
		}
		a.log.Warnw("admin method over tcp refused", "method", r.URL.Path, "client", p.Name)
		http.NotFound(w, r)
	})
}
