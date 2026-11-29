package auth

import (
	"strings"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// AllowedRoles returns roles from the (signer.v1.allowed_roles) option of a
// connect procedure like "/signer.v1.SignerService/SignEVM".
// Unknown procedure or a method without the option yields nil: deny.
func AllowedRoles(procedure string) []signerv1.Role {
	name := strings.TrimPrefix(procedure, "/")
	svc, method, ok := strings.Cut(name, "/")
	if !ok {
		return nil
	}

	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(svc))
	if err != nil {
		return nil
	}
	sd, ok := desc.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil
	}
	md := sd.Methods().ByName(protoreflect.Name(method))
	if md == nil {
		return nil
	}

	opts, ok := md.Options().(*descriptorpb.MethodOptions)
	if !ok || opts == nil {
		return nil
	}
	roles, _ := proto.GetExtension(opts, signerv1.E_AllowedRoles).([]signerv1.Role)
	return roles
}
