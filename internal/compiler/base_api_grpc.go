package compiler

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/grpcapplication"
	"github.com/910-software-solutions/stego/internal/types"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// grpcProcessComponent is the component whose processes serve each method of its proto files.
const grpcProcessComponent = "grpc-processes"

// RPCMethod is one gRPC method that a service serves, by its name package.Service/Method.
type RPCMethod struct {
	Name       string
	descriptor protoreflect.MethodDescriptor
	// lastVersion is the last major version of the API that has the method, and 0 when the current one has it.
	lastVersion int
}

// serviceMethods gives the gRPC methods that the declaration serves: with grpc-application the method of each command
// and query, and with grpc-processes each method of the proto files. read gives a proto file by its path in the service
// folder.
func serviceMethods(service *types.ServiceDeclaration, read func(name string) ([]byte, error)) ([]RPCMethod, error) {
	declared := map[string]int{}
	for _, command := range service.Commands {
		declared[command.Method] = command.LastVersion
	}
	for _, query := range service.Queries {
		declared[query.Method] = query.LastVersion
	}
	delete(declared, "")
	var methods []RPCMethod
	for _, name := range []string{grpcComponent, grpcProcessComponent} {
		config, given := service.Overrides[name].(map[string]any)
		if !given || (name == grpcComponent && len(declared) == 0) {
			continue
		}
		files, err := new(grpcapplication.Generator).InputFiles(config)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		inputs := map[string][]byte{}
		for _, file := range files {
			if !strings.HasSuffix(file.Path, ".proto") {
				continue
			}
			if inputs[file.Path], err = read(file.Path); err != nil {
				return nil, err
			}
		}
		services, err := grpcapplication.Services(config, inputs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, service := range services {
			for i := range service.Methods().Len() {
				method := service.Methods().Get(i)
				full := string(service.FullName()) + "/" + string(method.Name())
				last, serves := declared[full]
				if name == grpcProcessComponent || serves {
					methods = append(methods, RPCMethod{Name: full, descriptor: method, lastVersion: last})
				}
			}
		}
	}
	return methods, nil
}

// readProjectFile reads one file of the project folder by its path in it.
func readProjectFile(projectDir, name string, limit int64) ([]byte, error) {
	if err := gen.ValidatePath(name); err != nil {
		return nil, err
	}
	data, err := readLimited(filepath.Join(projectDir, filepath.FromSlash(name)), limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return data, nil
}

// compareMethods holds each gRPC method of the base against the method of the same name of the head. A message keeps
// each field by its number, with its name, type and place, because a client holds the generated types and can send the
// protobuf JSON form (AIP-180). A method of a version in gone goes with that version, which versionFaults judges.
func compareMethods(found *apiChanges, base, head []RPCMethod, gone []int) {
	for _, old := range base {
		at := slices.IndexFunc(head, func(m RPCMethod) bool { return m.Name == old.Name })
		if at < 0 && old.lastVersion != 0 && slices.Contains(gone, old.lastVersion) {
			continue
		}
		if at < 0 {
			found.add(old.Name, apiField{}, "the API no longer serves a gRPC method")
			continue
		}
		now := head[at].descriptor
		change := func(field apiField, format string, args ...any) {
			found.add(old.Name, field, fmt.Sprintf(format, args...))
		}
		if was, is := streams(old.descriptor), streams(now); was != is {
			change(apiField{}, "a gRPC method that was %s is now %s", was, is)
			continue
		}
		seen := map[protoreflect.FullName]bool{}
		compareMessages(change, "the request", old.descriptor.Input(), now.Input(), seen)
		compareMessages(change, "the answer", old.descriptor.Output(), now.Output(), seen)
	}
}

// streams names the kind of a method.
func streams(method protoreflect.MethodDescriptor) string {
	switch {
	case method.IsStreamingClient() && method.IsStreamingServer():
		return "a stream both ways"
	case method.IsStreamingClient():
		return "a stream of the client"
	case method.IsStreamingServer():
		return "a stream of the server"
	}
	return "one request and one answer"
}

// compareMessages compares two messages and each message and enum that their fields hold. what names the place of the
// message.
func compareMessages(change func(apiField, string, ...any), what string, old, now protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) {
	if old.FullName() != now.FullName() {
		change(apiField{}, "the message of %s changed from %s to %s", what, old.FullName(), now.FullName())
		return
	}
	if seen[old.FullName()] {
		return
	}
	seen[old.FullName()] = true
	for i := range old.Fields().Len() {
		before := old.Fields().Get(i)
		name := fmt.Sprintf("the field %s (number %d) of the message %s", before.Name(), before.Number(), old.FullName())
		field := apiField{string(old.FullName()), string(before.Name())}
		after := now.Fields().ByNumber(before.Number())
		if after == nil {
			change(field, "%s is gone", name)
			continue
		}
		if before.Name() != after.Name() || before.JSONName() != after.JSONName() {
			change(field, "%s is now named %s, in JSON %s", name, after.Name(), after.JSONName())
		}
		if was, is := fieldForm(before), fieldForm(after); was != is {
			change(field, "%s changed from %s to %s", name, was, is)
			continue
		}
		if was, is := choiceName(before), choiceName(after); was != is {
			change(field, "%s moved from %s to %s", name, was, is)
		}
		compareFieldTypes(change, field, name, before, after, seen)
	}
}

// compareFieldTypes follows the message or the enum of a field, or of the values of a map field.
func compareFieldTypes(change func(apiField, string, ...any), field apiField, name string, before, after protoreflect.FieldDescriptor, seen map[protoreflect.FullName]bool) {
	if before.IsMap() {
		before, after = before.MapValue(), after.MapValue()
	}
	if before.Message() != nil && after.Message() != nil {
		compareMessages(change, name, before.Message(), after.Message(), seen)
	}
	if before.Enum() == nil || after.Enum() == nil || seen[before.Enum().FullName()] {
		return
	}
	seen[before.Enum().FullName()] = true
	for i := range before.Enum().Values().Len() {
		value := before.Enum().Values().Get(i)
		text := fmt.Sprintf("the value %s (number %d) of the enum %s", value.Name(), value.Number(), before.Enum().FullName())
		if now := after.Enum().Values().ByName(value.Name()); now == nil {
			change(field, "%s is gone", text)
		} else if now.Number() != value.Number() {
			change(field, "%s now has the number %d", text, now.Number())
		}
	}
}

// fieldForm gives the type of a field as the proto file writes it, with its cardinality.
func fieldForm(field protoreflect.FieldDescriptor) string {
	if field.IsMap() {
		return "map<" + fieldForm(field.MapKey()) + ", " + fieldForm(field.MapValue()) + ">"
	}
	form := field.Kind().String()
	switch {
	case field.Message() != nil:
		form = string(field.Message().FullName())
	case field.Enum() != nil:
		form = string(field.Enum().FullName())
	}
	switch {
	case field.IsList():
		return "repeated " + form
	case field.HasOptionalKeyword():
		return "optional " + form
	}
	return form
}

// choiceName names the oneof that holds the field.
func choiceName(field protoreflect.FieldDescriptor) string {
	if one := field.ContainingOneof(); one != nil && !one.IsSynthetic() {
		return "the oneof " + string(one.Name())
	}
	return "no oneof"
}
