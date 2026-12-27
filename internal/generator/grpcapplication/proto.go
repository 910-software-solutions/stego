package grpcapplication

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/grpcapplication/grpcgen"
	"github.com/910-software-solutions/stego/internal/responsemapping"
	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/linker"
	gengo "google.golang.org/protobuf/cmd/protoc-gen-go/internal_gengo"
	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/pluginpb"
)

type source struct {
	File      string
	Import    string
	Reference string
}

func sources(config map[string]any) ([]source, error) {
	values, ok := config["proto_files"].([]any)
	if !ok || len(values) == 0 || len(values) > 128 {
		return nil, fmt.Errorf("grpc-application requires 1 to 128 proto_files")
	}
	result := make([]source, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		item, ok := value.(map[string]any)
		if !ok || len(item) < 2 || len(item) > 3 {
			return nil, fmt.Errorf("proto_files requires path and import_path")
		}
		file, ok1 := item["path"].(string)
		name, ok2 := item["import_path"].(string)
		if !ok1 || !ok2 || gen.ValidatePath(file) != nil || gen.ValidatePath(name) != nil || !strings.HasSuffix(file, ".proto") || !strings.HasSuffix(name, ".proto") || strings.HasPrefix(name, "google/protobuf/") || seen[name] {
			return nil, fmt.Errorf("invalid or duplicate protobuf source")
		}
		reference := ""
		if len(item) == 3 {
			reference, ok = item["reference"].(string)
			if !ok || gen.ValidatePath(reference) != nil || !strings.HasSuffix(reference, ".proto") {
				return nil, fmt.Errorf("proto_files reference must be a project-relative .proto path")
			}
		}
		seen[name] = true
		result = append(result, source{file, name, reference})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Import < result[j].Import })
	return result, nil
}

func (*Generator) InputFiles(config map[string]any) ([]gen.InputFile, error) {
	items, err := sources(config)
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		if !seen[item.File] {
			result = append(result, item.File)
			seen[item.File] = true
		}
		if item.Reference != "" && !seen[item.Reference] {
			result = append(result, item.Reference)
			seen[item.Reference] = true
		}
	}
	declared, err := processes(config)
	if err != nil {
		return nil, err
	}
	for _, p := range declared {
		name := path.Join(p.Factory, "rpc.go")
		if !seen[name] {
			result = append(result, name)
			seen[name] = true
		}
	}
	sort.Strings(result)
	return gen.SourceInputs(result), nil
}

func prepareProto(ctx gen.Context) (*protogen.Plugin, error) {
	items, err := sources(ctx.ComponentConfig)
	if err != nil {
		return nil, err
	}
	text, names, linked, err := compileSources(items, ctx.Inputs)
	if err != nil {
		return nil, err
	}
	if err := checkOverlays(ctx, items, linked); err != nil {
		return nil, err
	}
	request := &pluginpb.CodeGeneratorRequest{FileToGenerate: names, Parameter: proto.String("paths=source_relative")}
	visited := map[string]bool{}
	var appendFile func(protoreflect.FileDescriptor) error
	appendFile = func(file protoreflect.FileDescriptor) error {
		if visited[file.Path()] {
			return nil
		}
		visited[file.Path()] = true
		for i := 0; i < file.Imports().Len(); i++ {
			if err := appendFile(file.Imports().Get(i).FileDescriptor); err != nil {
				return err
			}
		}
		descriptor := protodesc.ToFileDescriptorProto(file)
		if _, local := text[file.Path()]; local {
			if descriptor.GetSyntax() != "proto3" {
				return fmt.Errorf("only proto3 API contracts are supported: %s", file.Path())
			}
			if descriptor.Options == nil {
				descriptor.Options = &descriptorpb.FileOptions{}
			}
			descriptor.Options.GoPackage = proto.String(path.Join(ctx.ModuleName, ctx.OutDirName, ctx.OutputNamespace, "pb", path.Dir(file.Path())))
		}
		request.ProtoFile = append(request.ProtoFile, descriptor)
		return nil
	}
	for _, file := range linked {
		if err := appendFile(file); err != nil {
			return nil, err
		}
	}
	plugin, err := (protogen.Options{}).New(request)
	if err != nil {
		return nil, err
	}
	for _, file := range plugin.Files {
		if !file.Generate {
			continue
		}
		if err := gen.ValidateGoImportNamespace(string(file.GoImportPath)); err != nil {
			return nil, fmt.Errorf("protobuf %s: %w", file.Desc.Path(), err)
		}
		if err := gen.ValidateGoLibraryName(string(file.GoPackageName)); err != nil {
			return nil, fmt.Errorf("protobuf %s: %w", file.Desc.Path(), err)
		}
	}
	return plugin, nil
}

// compileSources compiles the proto files of items from their text in inputs, by project path. It gives the text and
// the import path of each file, and the linked files.
func compileSources(items []source, inputs map[string][]byte) (map[string]string, []string, linker.Files, error) {
	text := map[string]string{}
	names := make([]string, len(items))
	for i, item := range items {
		data, ok := inputs[item.File]
		if !ok {
			return nil, nil, nil, fmt.Errorf("missing compiler input %q", item.File)
		}
		text[item.Import] = string(data)
		names[i] = item.Import
	}
	compiler := protocompile.Compiler{Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{Accessor: protocompile.SourceAccessorFromMap(text)}), MaxParallelism: 1, SourceInfoMode: protocompile.SourceInfoStandard}
	linked, err := compiler.Compile(context.Background(), names...)
	if err != nil {
		return nil, nil, nil, err
	}
	return text, names, linked, nil
}

// Methods gives the kind of each method, as package.Service/Method, of the services of the proto files that the
// setting proto_files of config names, whose text inputs holds by project path. Checking reads it to hold each
// command's and query's gRPC method to its kind (ST-DECL-INV73), and the compiler marks each query on a server stream
// as a stream query from it (ST-SUP-RC33-OC08).
func Methods(config map[string]any, inputs map[string][]byte) (map[string]declaration.MethodKind, error) {
	services, err := Services(config, inputs)
	if err != nil {
		return nil, err
	}
	methods := map[string]declaration.MethodKind{}
	for _, service := range services {
		for j := 0; j < service.Methods().Len(); j++ {
			m := service.Methods().Get(j)
			kind := declaration.MethodUnary
			switch {
			case m.IsStreamingClient() && m.IsStreamingServer():
				kind = declaration.MethodBidiStream
			case m.IsStreamingClient():
				kind = declaration.MethodClientStream
			case m.IsStreamingServer():
				kind = declaration.MethodServerStream
			}
			methods[string(service.FullName())+"/"+string(m.Name())] = kind
		}
	}
	return methods, nil
}

// Services gives the services of the proto files that the setting proto_files of config names, whose text inputs holds
// by project path, in the order of their import paths. The check against the base compares them (ST-GEN-INV46).
func Services(config map[string]any, inputs map[string][]byte) ([]protoreflect.ServiceDescriptor, error) {
	items, err := sources(config)
	if err != nil {
		return nil, err
	}
	_, _, linked, err := compileSources(items, inputs)
	if err != nil {
		return nil, fmt.Errorf("the proto files of grpc-application do not compile: %w", err)
	}
	var services []protoreflect.ServiceDescriptor
	for _, file := range linked {
		for i := 0; i < file.Services().Len(); i++ {
			services = append(services, file.Services().Get(i))
		}
	}
	return services, nil
}

func generateProto(ctx gen.Context) ([]gen.File, []string, error) {
	plugin, err := prepareProto(ctx)
	if err != nil {
		return nil, nil, err
	}
	mappings, err := responseMappings(ctx, plugin)
	if err != nil {
		return nil, nil, err
	}
	mappingFile, err := renderResponseMappings(ctx, plugin, mappings)
	if err != nil {
		return nil, nil, err
	}
	var methods []string
	for _, file := range plugin.Files {
		if file.Generate {
			for _, service := range file.Services {
				for _, method := range service.Methods {
					methods = append(methods, "/"+string(service.Desc.FullName())+"/"+string(method.Desc.Name()))
				}
			}
			gengo.GenerateFile(plugin, file)
			grpcgen.GenerateFile(plugin, file)
		}
	}
	response := plugin.Response()
	if response.GetError() != "" {
		return nil, nil, fmt.Errorf("protobuf generation: %s", response.GetError())
	}
	result := make([]gen.File, 0, len(response.File))
	for _, file := range response.File {
		result = append(result, gen.File{Path: path.Join(ctx.OutputNamespace, "pb", file.GetName()), Content: []byte(file.GetContent())})
	}
	items, err := sources(ctx.ComponentConfig)
	if err != nil {
		return nil, nil, err
	}
	refs, err := overlays(ctx, items)
	if err != nil {
		return nil, nil, err
	}
	for _, file := range plugin.Files {
		if !file.Generate {
			continue
		}
		for _, overlay := range refs {
			if overlay.Import != file.Desc.Path() {
				continue
			}
			test, err := overlayTestFile(ctx, overlay, file)
			if err != nil {
				return nil, nil, err
			}
			result = append(result, *test)
		}
	}
	if mappingFile != nil {
		result = append(result, *mappingFile)
	}
	if hasJSONMappings(mappings) {
		code, err := responsemapping.JSONStringsSource("mapping")
		if err != nil {
			return nil, nil, err
		}
		result = append(result, gen.File{Path: path.Join(ctx.OutputNamespace, "mapping/json_strings.go"), Content: code})
	}
	sort.Strings(methods)
	return result, methods, nil
}
