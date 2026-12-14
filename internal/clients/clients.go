// Package clients is the registry of TCP clients of the signer. A client is
// identified only by the SPKI pin of its TLS certificate (no CA): the pin maps
// to a name and a role.
//
// Clients come from two places:
//   - server.clients in config (read-only here);
//   - joined: registered over TCP with a join token (SignerService.Join),
//     stored in the database and removable with RemoveClient.
//
// Join tokens live in memory only: a restart closes every open token. A token
// is used once, expires, and too many wrong secrets close all tokens.
package clients

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/storage"
)

const (
	// DefaultTTL and MaxTTL bound the lifetime of a join token.
	DefaultTTL = 30 * time.Minute
	MaxTTL     = 24 * time.Hour
	// DefaultName is the client name when the token does not set one.
	DefaultName = "dv-processing"

	secretSize = 16
	// maxFailures wrong secrets close every open token: guessing is
	// hopeless anyway (128 bits), this keeps the window short.
	maxFailures = 5
	maxTokens   = 16
	maxNameLen  = 64
)

const (
	SourceConfig = "config"
	SourceJoined = "joined"
)

var (
	// ErrBadSecret: unknown, used or expired join secret.
	ErrBadSecret = errors.New("join secret is unknown, used or expired")
	// ErrNameTaken: another client already has the name of the token.
	ErrNameTaken = errors.New("a client with this name is already registered")
	// ErrNotFound: no joined client with this pin.
	ErrNotFound = errors.New("no joined client with this pin")
	// ErrFromConfig: the client is in server.clients; edit the config instead.
	ErrFromConfig = errors.New("the client is in server.clients of the config: remove it there")
	// ErrInvalid: a bad name, role, ttl or pin.
	ErrInvalid = errors.New("invalid argument")
)

// Client is a registered TCP client.
type Client struct {
	Name   string
	Role   signerv1.Role
	Pin    string // lowercase hex sha256 of the SubjectPublicKeyInfo
	Source string // SourceConfig or SourceJoined
	// Created is set for joined clients.
	Created time.Time
}

type record struct {
	Name    string        `json:"name"`
	Role    signerv1.Role `json:"role"`
	Created time.Time     `json:"created"`
}

type token struct {
	name    string
	role    signerv1.Role
	replace bool
	expires time.Time
}

// Registry is safe for concurrent use.
type Registry struct {
	db  *storage.DB
	now func() time.Time

	mu       sync.RWMutex
	static   map[string]Client
	joined   map[string]Client
	tokens   map[[sha256.Size]byte]token
	failures int
}

// New loads the clients from config and the joined ones from db. now may be nil.
func New(db *storage.DB, fromConfig []config.Client, now func() time.Time) (*Registry, error) {
	if now == nil {
		now = time.Now
	}
	r := &Registry{
		db:     db,
		now:    now,
		static: map[string]Client{},
		joined: map[string]Client{},
		tokens: map[[sha256.Size]byte]token{},
	}

	for _, c := range fromConfig {
		role, err := ParseRole(c.Role)
		if err != nil {
			return nil, fmt.Errorf("server.clients %q: %w", c.Name, err)
		}
		pin, err := NormalizePin(c.Pin)
		if err != nil {
			return nil, fmt.Errorf("server.clients %q: %w", c.Name, err)
		}
		r.static[pin] = Client{Name: c.Name, Role: role, Pin: pin, Source: SourceConfig}
	}

	err := db.Scan(storage.PrefixClients, func(key string, value []byte) error {
		var rec record
		if err := json.Unmarshal(value, &rec); err != nil {
			return fmt.Errorf("client record %s: %w", key, err)
		}
		pin := strings.TrimPrefix(key, storage.PrefixClients)
		r.joined[pin] = Client{Name: rec.Name, Role: rec.Role, Pin: pin, Source: SourceJoined, Created: rec.Created}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load joined clients: %w", err)
	}
	return r, nil
}

// ParseRole maps a config role to the proto role. Admin never exists on TCP.
func ParseRole(s string) (signerv1.Role, error) {
	switch s {
	case "processing":
		return signerv1.Role_ROLE_PROCESSING, nil
	case "monitoring":
		return signerv1.Role_ROLE_MONITORING, nil
	default:
		return signerv1.Role_ROLE_UNSPECIFIED, fmt.Errorf("%w: role %q is not allowed on TCP (processing, monitoring)", ErrInvalid, s)
	}
}

// NormalizePin checks a hex sha256 and lowercases it.
func NormalizePin(s string) (string, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("%w: pin must be a hex sha256 (64 characters)", ErrInvalid)
	}
	return hex.EncodeToString(b), nil
}

// Lookup finds a client by pin. Clients from config win over joined ones.
func (r *Registry) Lookup(pin string) (Client, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if c, ok := r.static[pin]; ok {
		return c, true
	}
	c, ok := r.joined[pin]
	return c, ok
}

// JoinOpen reports whether an unexpired join token exists: only then may a
// client with an unknown pin complete the TLS handshake.
func (r *Registry) JoinOpen() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	for _, t := range r.tokens {
		if now.Before(t.expires) {
			return true
		}
	}
	return false
}

// CreateToken opens a join token and returns its secret (shown once).
func (r *Registry) CreateToken(name string, role signerv1.Role, ttl time.Duration, replace bool) ([]byte, time.Time, error) {
	if name == "" {
		name = DefaultName
	}
	if len(name) > maxNameLen || strings.ContainsFunc(name, func(c rune) bool { return c < 0x21 || c > 0x7e }) {
		return nil, time.Time{}, fmt.Errorf("%w: name must be 1..%d printable ASCII characters without spaces", ErrInvalid, maxNameLen)
	}
	if role == signerv1.Role_ROLE_UNSPECIFIED {
		role = signerv1.Role_ROLE_PROCESSING
	}
	if role != signerv1.Role_ROLE_PROCESSING && role != signerv1.Role_ROLE_MONITORING {
		return nil, time.Time{}, fmt.Errorf("%w: role must be processing or monitoring", ErrInvalid)
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < time.Minute || ttl > MaxTTL {
		return nil, time.Time{}, fmt.Errorf("%w: ttl must be 1m..%s", ErrInvalid, MaxTTL)
	}

	secret := make([]byte, secretSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, time.Time{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropExpired()
	if len(r.tokens) >= maxTokens {
		return nil, time.Time{}, fmt.Errorf("%w: too many open join tokens", ErrInvalid)
	}
	expires := r.now().Add(ttl)
	r.tokens[sha256.Sum256(secret)] = token{name: name, role: role, replace: replace, expires: expires}
	return secret, expires, nil
}

// Join registers pin with the token of secret and consumes the token.
func (r *Registry) Join(pin string, secret []byte) (Client, error) {
	pin, err := NormalizePin(pin)
	if err != nil {
		return Client{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropExpired()

	h := sha256.Sum256(secret)
	t, ok := r.tokens[h]
	if !ok {
		r.failures++
		if r.failures >= maxFailures {
			clear(r.tokens)
			r.failures = 0
		}
		return Client{}, ErrBadSecret
	}
	if c, ok := r.static[pin]; ok {
		return c, nil // nothing to register; the token stays for its client
	}

	var replaced []string
	for p, c := range r.joined {
		if c.Name == t.name && p != pin {
			replaced = append(replaced, p)
		}
	}
	for _, c := range r.static {
		if c.Name == t.name {
			return Client{}, ErrNameTaken
		}
	}
	if len(replaced) > 0 && !t.replace {
		return Client{}, ErrNameTaken
	}

	c := Client{Name: t.name, Role: t.role, Pin: pin, Source: SourceJoined, Created: r.now().UTC()}
	value, err := json.Marshal(record{Name: c.Name, Role: c.Role, Created: c.Created})
	if err != nil {
		return Client{}, err
	}
	err = r.db.Update(func(tx *storage.Txn) error {
		for _, p := range replaced {
			if err := tx.Delete(storage.PrefixClients + p); err != nil {
				return err
			}
		}
		return tx.Set(storage.PrefixClients+pin, value)
	})
	if err != nil {
		return Client{}, fmt.Errorf("store client: %w", err)
	}

	for _, p := range replaced {
		delete(r.joined, p)
	}
	r.joined[pin] = c
	delete(r.tokens, h)
	r.failures = 0
	return c, nil
}

// Remove deletes a joined client.
func (r *Registry) Remove(pin string) (Client, error) {
	pin, err := NormalizePin(pin)
	if err != nil {
		return Client{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.joined[pin]
	if !ok {
		if _, ok := r.static[pin]; ok {
			return Client{}, ErrFromConfig
		}
		return Client{}, ErrNotFound
	}
	if err := r.db.Delete(storage.PrefixClients + pin); err != nil {
		return Client{}, fmt.Errorf("delete client: %w", err)
	}
	delete(r.joined, pin)
	return c, nil
}

// List returns every client, config ones first, each group sorted by name.
func (r *Registry) List() []Client {
	r.mu.RLock()
	defer r.mu.RUnlock()

	sorted := func(m map[string]Client) []Client {
		out := make([]Client, 0, len(m))
		for _, c := range m {
			out = append(out, c)
		}
		slices.SortFunc(out, func(a, b Client) int {
			return strings.Compare(a.Name+a.Pin, b.Name+b.Pin)
		})
		return out
	}
	return append(sorted(r.static), sorted(r.joined)...)
}

func (r *Registry) dropExpired() {
	now := r.now()
	for h, t := range r.tokens {
		if !now.Before(t.expires) {
			delete(r.tokens, h)
		}
	}
}
