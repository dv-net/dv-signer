package config

import (
	"errors"
	"fmt"
	"time"

	"github.com/dv-net/mx/logger"
	"github.com/go-playground/validator/v10"
)

// Config is the dv-signer configuration.
//
// Never put secrets here: master password, KEK/DEK and seeds are never part of
// the config, env or flags (/proc/<pid>/environ and /proc/<pid>/cmdline are readable).
type Config struct {
	Log      logger.Config `yaml:"log"`
	Server   Server        `yaml:"server"`
	Storage  Storage       `yaml:"storage"`
	Vault    Vault         `yaml:"vault"`
	Networks Networks      `yaml:"networks"`
	Policy   Policy        `yaml:"policy"`
}

// Server is the single TLS 1.3 + mTLS listener plus the admin unix socket.
type Server struct {
	Listen          string        `yaml:"listen" default:"localhost:9443" validate:"required,hostname_port" usage:"single listen address (TLS 1.3, mTLS required)" example:"0.0.0.0:9443"`
	CertFile        string        `yaml:"cert_file" validate:"required,file" usage:"server TLS certificate (PEM)" example:"/etc/dv-signer/tls/server.pem"`
	KeyFile         string        `yaml:"key_file" validate:"required,file" usage:"server TLS private key (PEM), mode 0600" example:"/etc/dv-signer/tls/server.key"`
	ClientCAFile    string        `yaml:"client_ca_file" validate:"required,file" usage:"CA that issues client certificates" example:"/etc/dv-signer/tls/clients-ca.pem"`
	Clients         []Client      `yaml:"clients" usage:"allowed clients, matched by pinned SPKI fingerprint"`
	AdminSocket     string        `yaml:"admin_socket" default:"/run/dv-signer/admin.sock" validate:"required" usage:"unix socket of the admin role (init, unlock, backup, export); admin is never served on TCP" example:"/run/dv-signer/admin.sock"`
	AdminUIDs       []uint32      `yaml:"admin_uids" env:"ADMIN_UIDS" validate:"required,min=1" usage:"uids allowed to use the admin socket (checked by SO_PEERCRED)" example:"0,1001"`
	AdminGroup      string        `yaml:"admin_group" usage:"group owning the admin socket (mode 0660); empty keeps the process group" example:"dv-signer-admin"`
	ReadTimeout     time.Duration `yaml:"read_timeout" default:"10s" usage:"request read timeout" example:"10s"`
	WriteTimeout    time.Duration `yaml:"write_timeout" default:"30s" usage:"response write timeout" example:"30s"`
	MaxRequestBytes int64         `yaml:"max_request_bytes" default:"1048576" validate:"gte=1024" usage:"max request body size in bytes (PSBT with many inputs can be large)" example:"1048576"`
	RateLimitRPS    int           `yaml:"rate_limit_rps" default:"50" validate:"gte=1" usage:"max requests per second per client" example:"50"`
}

// Client is an allowed mTLS client. Role is taken from here, not from the certificate.
//
// Keys must be single words equal to the field name: aconfig maps slice-of-struct
// elements via strings.Title(key) + FieldByName and ignores yaml tags.
type Client struct {
	Name string `yaml:"name" validate:"required"`
	// Role of the client on TCP. Admin is not allowed here: it exists only on the admin socket.
	Role string `yaml:"role" validate:"required,oneof=processing monitoring"`
	// Pin is hex sha256 of the client certificate SubjectPublicKeyInfo (DER).
	Pin string `yaml:"pin" validate:"required,hexadecimal,len=64"`
}

// Validate checks clients: mx/cfg does not validate struct elements inside slices.
func (s *Server) Validate() error {
	if len(s.Clients) == 0 {
		return errors.New("server.clients: at least one client is required")
	}

	v := validator.New()
	names := make(map[string]struct{}, len(s.Clients))
	pins := make(map[string]struct{}, len(s.Clients))

	for i, c := range s.Clients {
		if err := v.Struct(c); err != nil {
			return fmt.Errorf("server.clients[%d]: %w", i, err)
		}
		if _, ok := names[c.Name]; ok {
			return fmt.Errorf("server.clients[%d]: duplicate name %q", i, c.Name)
		}
		if _, ok := pins[c.Pin]; ok {
			return fmt.Errorf("server.clients[%d]: duplicate pin", i)
		}
		names[c.Name] = struct{}{}
		pins[c.Pin] = struct{}{}
	}

	return nil
}

type Storage struct {
	Path        string `yaml:"path" default:"/var/lib/dv-signer/db" validate:"required" usage:"pebble database directory (mode 0700)" example:"/var/lib/dv-signer/db"`
	CacheSizeMB int64  `yaml:"cache_size_mb" default:"64" validate:"gte=8" usage:"pebble block cache size in MiB" example:"64"`
	BackupDir   string `yaml:"backup_dir" default:"/var/lib/dv-signer/backup" usage:"target directory for admin Backup (pebble checkpoint)" example:"/var/lib/dv-signer/backup"`
}

type Vault struct {
	InitArgon2        Argon2        `yaml:"init_argon2" env:"INIT_ARGON2" usage:"argon2id params used only by init of a new vault; existing vault uses params from its header"`
	MaxUnlockAttempts int           `yaml:"max_unlock_attempts" default:"5" validate:"gte=1" usage:"failed unlock attempts before cooldown" example:"5"`
	UnlockCooldown    time.Duration `yaml:"unlock_cooldown" default:"15m" usage:"unlock is blocked for this duration after max attempts" example:"15m"`
	AutoLockIdle      time.Duration `yaml:"auto_lock_idle" default:"0s" usage:"lock vault after inactivity; 0 disables" example:"0s"`
}

type Argon2 struct {
	MemoryMiB uint32 `yaml:"memory_mib" env:"MEMORY_MIB" default:"256" validate:"gte=64" usage:"argon2id memory in MiB" example:"256"`
	Time      uint32 `yaml:"time" default:"3" validate:"gte=2" usage:"argon2id iterations" example:"3"`
	Threads   uint32 `yaml:"threads" default:"4" validate:"gte=1,lte=255" usage:"argon2id parallelism" example:"4"`
}

type Networks struct {
	Testnet     bool     `yaml:"testnet" default:"false" usage:"use testnet params for address encoding" example:"false"`
	Enabled     []string `yaml:"enabled" validate:"required,min=1,dive,oneof=btc ltc bch doge evm tron ton" usage:"enabled networks" example:"btc,ltc,bch,doge,evm,tron,ton"`
	EVMChainIDs []uint64 `yaml:"evm_chain_ids" env:"EVM_CHAIN_IDS" usage:"allowlist of EVM chain ids; required when evm is enabled" example:"1,56,137,42161,10,59144"`
}

func (n *Networks) Validate() error {
	for _, name := range n.Enabled {
		if name == "evm" && len(n.EVMChainIDs) == 0 {
			return errors.New("networks.evm_chain_ids: required when evm is enabled")
		}
	}
	return nil
}

// Policy holds global hard caps. Per-owner rules live in storage and are changed via admin API.
type Policy struct {
	External            ExternalPolicy `yaml:"external"`
	AllowedEVMSelectors []string       `yaml:"allowed_evm_selectors" default:"a9059cbb" validate:"dive,hexadecimal,len=8" usage:"allowed EVM call selectors (hex, no 0x)" example:"a9059cbb"`
}

type ExternalPolicy struct {
	MaxPerTx      map[string]string `yaml:"max_per_tx" validate:"dive,keys,min=1,endkeys,numeric" usage:"asset -> max decimal amount per transaction"`
	MaxPerDay     map[string]string `yaml:"max_per_day" validate:"dive,keys,min=1,endkeys,numeric" usage:"asset -> max decimal amount per 24h"`
	ColdListDelay time.Duration     `yaml:"cold_list_delay" default:"0s" usage:"attested cold wallet list becomes active after this delay; 0 = immediately" example:"24h"`
	ApprovalTTL   time.Duration     `yaml:"approval_ttl" default:"24h" validate:"gt=0" usage:"how long a TOTP-approved withdrawal can be signed (incl. fee bumps)" example:"24h"`
}
