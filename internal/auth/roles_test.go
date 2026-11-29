package auth

import (
	"slices"
	"testing"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Every RPC must declare allowed_roles, otherwise it is unreachable (fail closed).
// This test catches a new RPC added without the option.
func TestEveryMethodHasRoles(t *testing.T) {
	services := []protoreflect.ServiceDescriptor{
		signerv1.File_signer_v1_signer_proto.Services().ByName("SignerService"),
		signerv1.File_signer_v1_admin_proto.Services().ByName("AdminService"),
	}

	for _, sd := range services {
		for i := range sd.Methods().Len() {
			md := sd.Methods().Get(i)
			procedure := "/" + string(sd.FullName()) + "/" + string(md.Name())
			if len(AllowedRoles(procedure)) == 0 {
				t.Errorf("%s: no allowed_roles option", procedure)
			}
		}
	}
}

func TestAllowedRoles(t *testing.T) {
	tests := []struct {
		procedure string
		allowed   []signerv1.Role
		denied    []signerv1.Role
	}{
		{
			procedure: signerv1connect.SignerServiceSignEVMProcedure,
			allowed:   []signerv1.Role{signerv1.Role_ROLE_PROCESSING},
			denied:    []signerv1.Role{signerv1.Role_ROLE_ADMIN, signerv1.Role_ROLE_MONITORING},
		},
		{
			procedure: signerv1connect.SignerServiceStatusProcedure,
			allowed:   []signerv1.Role{signerv1.Role_ROLE_PROCESSING, signerv1.Role_ROLE_MONITORING, signerv1.Role_ROLE_ADMIN},
			denied:    []signerv1.Role{signerv1.Role_ROLE_UNSPECIFIED},
		},
		{
			procedure: signerv1connect.AdminServiceUnlockProcedure,
			allowed:   []signerv1.Role{signerv1.Role_ROLE_ADMIN},
			denied:    []signerv1.Role{signerv1.Role_ROLE_PROCESSING, signerv1.Role_ROLE_MONITORING},
		},
	}

	for _, tt := range tests {
		roles := AllowedRoles(tt.procedure)
		for _, r := range tt.allowed {
			if !slices.Contains(roles, r) {
				t.Errorf("%s: %s must be allowed", tt.procedure, r)
			}
		}
		for _, r := range tt.denied {
			if slices.Contains(roles, r) {
				t.Errorf("%s: %s must be denied", tt.procedure, r)
			}
		}
	}

	for _, p := range []string{"", "/", "/signer.v1.SignerService/Nope", "/nope.Service/X", "garbage"} {
		if roles := AllowedRoles(p); roles != nil {
			t.Errorf("%q: expected nil, got %v", p, roles)
		}
	}
}
