package command

import (
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// fileMember is one declared member of the request message that names files of the request.
type fileMember struct {
	path string
	// steps are the Go names of the members of the path, and lists tells which of them are lists.
	steps []string
	lists []bool
}

// hasFiles tells whether the command takes files with its request, or writes an entity with a file field.
func (c *command) hasFiles() bool {
	return c.decl.Files != nil || slices.ContainsFunc(c.writes, (*entity).hasFiles)
}

// planFiles finds the declared file members of a command in its request message (ST-DECL-EN18): each path names
// message members and ends in a string, or a list of strings, that names a part of the request (ST-SUP-RC20-OC66).
func planFiles(cmd *command) error {
	if cmd.decl.Files == nil {
		return nil
	}
	for _, path := range cmd.decl.Files.Members {
		member, err := fileMemberOf(cmd.request.source, path)
		if err != nil {
			return fmt.Errorf("command: files.members of the command %s names %s: %w", cmd.decl.Name, path, err)
		}
		cmd.files = append(cmd.files, member)
	}
	return nil
}

func fileMemberOf(message *protogen.Message, path string) (fileMember, error) {
	out := fileMember{path: path}
	names := strings.Split(path, ".")
	for i, name := range names {
		k := slices.IndexFunc(message.Fields, func(f *protogen.Field) bool {
			return f.Desc.JSONName() == name || string(f.Desc.Name()) == name
		})
		if k < 0 {
			return out, fmt.Errorf("the message %s has no member %s", message.GoIdent.GoName, name)
		}
		f := message.Fields[k]
		last := i == len(names)-1
		switch {
		case f.Desc.IsMap():
			return out, fmt.Errorf("the member %s of %s is a map; a file is named by a string, or by a list", name, message.GoIdent.GoName)
		case SecretMember(f.Desc):
			return out, fmt.Errorf("the member %s of %s is marked debug_redact, and the name of a part of the request is no secret", name, message.GoIdent.GoName)
		case last && f.Desc.Kind() != protoreflect.StringKind:
			return out, fmt.Errorf("the member %s of %s is not a string", name, message.GoIdent.GoName)
		case !last && f.Message == nil:
			return out, fmt.Errorf("the member %s of %s is not a message", name, message.GoIdent.GoName)
		}
		out.steps = append(out.steps, f.GoName)
		out.lists = append(out.lists, f.Desc.IsList())
		message = f.Message
	}
	return out, nil
}

// renderRequestFiles writes Files of the ServeSpec of a command that takes files with its request
// (ST-SUP-RC20-OC66): its limits, and the names of the files that the request message holds.
func renderRequestFiles(w *writer, c *command) {
	if c.decl.Files == nil {
		return
	}
	w.f("\t\tFiles: &command.RequestFiles[*commands.%s]{\n\t\t\tCount: %d,\n\t\t\tBytes: %d,\n\t\t\tNames: func(request *commands.%s) (names []string) {\n",
		c.request.name, c.decl.Files.Count(), c.decl.Files.Bytes(), c.request.name)
	for _, m := range c.files {
		value, open := "request", 0
		for i, step := range m.steps {
			value += ".Get" + step + "()"
			last := i == len(m.steps)-1
			switch {
			case last && m.lists[i]:
				w.f("names = append(names, %s...)\n", value)
			case last:
				w.f("names = append(names, %s)\n", value)
			case m.lists[i]:
				w.f("for _, v%d := range %s {\n", i, value)
				value = fmt.Sprintf("v%d", i)
				open++
			}
		}
		w.f("%s", strings.Repeat("}\n", open))
	}
	w.f("\t\t\t\treturn names\n\t\t\t},\n\t\t},\n")
}
