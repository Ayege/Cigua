package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	// The Go stubs register the contract's files: the descriptor set must
	// describe the same ones (matchStubs).
	_ "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

const (
	// protoRoot is the buf module (buf.yaml): descriptor paths are relative to it.
	protoRoot = "contracts/proto"
	// descriptorSet holds the contract's descriptors with their comments.
	// `make proto` writes it with buf; protoc-gen-go drops the comments from
	// the descriptors it embeds in the Go stubs.
	descriptorSet = "contracts/gen/descriptor-set.binpb"
)

func contractPage(root string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(root, descriptorSet))
	if err != nil {
		return nil, err
	}
	set := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(raw, set); err != nil {
		return nil, fmt.Errorf("%s: %w", descriptorSet, err)
	}
	if err := matchStubs(set, protoregistry.GlobalFiles); err != nil {
		return nil, err
	}
	return renderContract(root, set)
}

// matchStubs fails when a file in the descriptor set differs from the file
// its Go stubs describe, comments aside, so a page is never generated from
// a descriptor set older than the stubs (`make proto` writes both).
func matchStubs(set *descriptorpb.FileDescriptorSet, stubs *protoregistry.Files) error {
	for _, f := range set.File {
		fd, err := stubs.FindFileByPath(f.GetName())
		if err != nil {
			return fmt.Errorf("%s: %s has no Go stubs; run `make proto`", descriptorSet, f.GetName())
		}
		bare := proto.Clone(f).(*descriptorpb.FileDescriptorProto)
		bare.SourceCodeInfo = nil
		if !proto.Equal(bare, protodesc.ToFileDescriptorProto(fd)) {
			return fmt.Errorf("%s: %s differs from its Go stubs; run `make proto`", descriptorSet, f.GetName())
		}
	}
	return nil
}

func renderContract(root string, set *descriptorpb.FileDescriptorSet) ([]byte, error) {
	files := linked{set: new(protoregistry.Files), imports: protoregistry.GlobalFiles}
	r := contract{heads: map[protoreflect.FullName]string{}}
	docs := make([]fileDoc, len(set.File))
	anchors := map[string]protoreflect.FullName{}
	for i, f := range set.File {
		fd, err := protodesc.NewFile(f, files)
		if err == nil {
			err = files.set.RegisterFile(fd)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", descriptorSet, err)
		}
		if docs[i], err = newFileDoc(root, fd); err != nil {
			return nil, fmt.Errorf("%s: %w", f.GetName(), err)
		}
		for _, d := range docs[i].types() {
			h := strings.TrimPrefix(string(d.FullName()), string(fd.Package())+".")
			if other, ok := anchors[anchor(h)]; ok {
				return nil, fmt.Errorf("%s and %s would share the heading anchor #%s", other, d.FullName(), anchor(h))
			}
			anchors[anchor(h)] = d.FullName()
			r.heads[d.FullName()] = h
		}
	}
	r.b = page("Plugin contract", link(protoRoot)+" (through the descriptor set "+link(descriptorSet)+
		", which `make proto` writes with buf)",
		"Every gRPC service, message and enum of the plugin contract: what a detector, extractor or "+
			"target adapter plugin serves, and what the guard and the campaign runner send it. The contract "+
			"is v1-stable: changes are additive, and `buf breaking` checks every change in CI "+
			"([compatibility](../compatibility.md)). How to write a plugin: "+
			"[in Python](../guides/10-write-a-detector-plugin.md), [in Go](../guides/14-write-a-go-detector-plugin.md).")
	for _, d := range docs {
		if err := r.file(d); err != nil {
			return nil, fmt.Errorf("%s: %w", d.fd.Path(), err)
		}
	}
	return []byte(r.b.String()), nil
}

// linked resolves names from the contract's files, then from the files
// the binary links: the set holds no imports (buf --exclude-imports), and
// the contract imports well-known types only.
type linked struct{ set, imports *protoregistry.Files }

func (l linked) FindFileByPath(path string) (protoreflect.FileDescriptor, error) {
	if fd, err := l.set.FindFileByPath(path); err == nil {
		return fd, nil
	}
	return l.imports.FindFileByPath(path)
}

func (l linked) FindDescriptorByName(name protoreflect.FullName) (protoreflect.Descriptor, error) {
	if d, err := l.set.FindDescriptorByName(name); err == nil {
		return d, nil
	}
	return l.imports.FindDescriptorByName(name)
}

// fileDoc is one file of the contract and the types its page documents.
type fileDoc struct {
	fd    protoreflect.FileDescriptor
	src   string // the .proto file, relative to the repository root
	msgs  []protoreflect.MessageDescriptor
	enums []protoreflect.EnumDescriptor
}

// newFileDoc checks that a file holds only what the page renders and lists
// its messages and enums.
func newFileDoc(root string, fd protoreflect.FileDescriptor) (fileDoc, error) {
	if fd.Syntax() != protoreflect.Proto3 {
		return fileDoc{}, fmt.Errorf("syntax %s: only proto3 files are rendered", fd.Syntax())
	}
	if fd.Extensions().Len() > 0 {
		return fileDoc{}, errors.New("extensions are not rendered")
	}
	d := fileDoc{fd: fd, src: protoRoot + "/" + fd.Path()}
	if _, err := os.Stat(filepath.Join(root, d.src)); err != nil {
		return fileDoc{}, fmt.Errorf("its source: %w", err)
	}
	d.collect(fd.Messages(), fd.Enums())
	return d, nil
}

// collect lists messages and enums in declaration order, each nested type
// after its parent. Map entries are fields' types, not messages to document.
func (d *fileDoc) collect(ms protoreflect.MessageDescriptors, es protoreflect.EnumDescriptors) {
	for i := range es.Len() {
		d.enums = append(d.enums, es.Get(i))
	}
	for i := range ms.Len() {
		if m := ms.Get(i); !m.IsMapEntry() {
			d.msgs = append(d.msgs, m)
			d.collect(m.Messages(), m.Enums())
		}
	}
}

// types lists every type that gets a heading: services, messages, enums.
func (d fileDoc) types() []protoreflect.Descriptor {
	svcs := d.fd.Services()
	out := make([]protoreflect.Descriptor, 0, svcs.Len()+len(d.msgs)+len(d.enums))
	for i := range svcs.Len() {
		out = append(out, svcs.Get(i))
	}
	for _, m := range d.msgs {
		out = append(out, m)
	}
	for _, e := range d.enums {
		out = append(out, e)
	}
	return out
}

// contract renders the files of one descriptor set onto one page.
type contract struct {
	b *strings.Builder
	// heads holds the heading of every documented type: its name within its
	// package (Outer.Inner when nested).
	heads map[protoreflect.FullName]string
}

// anchor is the heading anchor GitHub and the site's toc extension both make
// for a heading of identifier characters and dots: lower case, no dots.
func anchor(heading string) string {
	return strings.ToLower(strings.ReplaceAll(heading, ".", ""))
}

func (r *contract) file(d fileDoc) error {
	fmt.Fprintf(r.b, "## %s\n\n", text(string(d.fd.Package())))
	// The file's leading comment sits on its syntax statement.
	if c := comments(d.fd.SourceLocations().ByPath(protoreflect.SourcePath{12})); c != "" {
		r.b.WriteString(cell(c) + "\n\n")
	}
	fmt.Fprintf(r.b, "Defined in %s.\n\n", link(d.src))
	if svcs := d.fd.Services(); svcs.Len() > 0 {
		r.b.WriteString("### Services\n\n")
		for i := range svcs.Len() {
			r.service(svcs.Get(i))
		}
	}
	if len(d.msgs) > 0 {
		r.b.WriteString("### Messages\n\n")
		for _, m := range d.msgs {
			if err := r.message(m); err != nil {
				return fmt.Errorf("%s: %w", m.FullName(), err)
			}
		}
	}
	if len(d.enums) > 0 {
		r.b.WriteString("### Enums\n\n")
		for _, e := range d.enums {
			r.enum(e)
		}
	}
	return nil
}

// heading writes a type's heading and its comment.
func (r *contract) heading(d protoreflect.Descriptor) {
	fmt.Fprintf(r.b, "#### %s\n\n", text(r.heads[d.FullName()]))
	if c := describe(d, ""); c != "" {
		r.b.WriteString(c + "\n\n")
	}
}

func (r *contract) service(s protoreflect.ServiceDescriptor) {
	r.heading(s)
	rows := make([][]string, 0, s.Methods().Len())
	for i := range s.Methods().Len() {
		m := s.Methods().Get(i)
		in, out := r.typeRef(m.Input().FullName()), r.typeRef(m.Output().FullName())
		if m.IsStreamingClient() {
			in = "stream " + in
		}
		if m.IsStreamingServer() {
			out = "stream " + out
		}
		rows = append(rows, []string{code(string(m.Name())), in, out, describe(m, "")})
	}
	table(r.b, []string{"RPC", "Request", "Response", "Description"}, rows)
	r.b.WriteString("\n")
}

func (r *contract) message(m protoreflect.MessageDescriptor) error {
	if m.Extensions().Len() > 0 {
		return errors.New("extensions are not rendered")
	}
	r.heading(m)
	fields := m.Fields()
	if fields.Len() == 0 {
		r.b.WriteString("No fields.\n\n")
	} else {
		rows := make([][]string, 0, fields.Len())
		for i := range fields.Len() {
			f := fields.Get(i)
			note := ""
			if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() {
				note = "One of " + code(string(o.Name())) + "."
			}
			rows = append(rows, []string{code(string(f.Name())), fmt.Sprint(f.Number()), r.fieldType(f), describe(f, note)})
		}
		table(r.b, []string{"Field", "Number", "Type", "Description"}, rows)
		r.b.WriteString("\n")
	}
	ranges := m.ReservedRanges()
	nums := make([][2]int32, ranges.Len())
	for i := range nums {
		nums[i] = [2]int32{int32(ranges.Get(i)[0]), int32(ranges.Get(i)[1]) - 1} // end exclusive
	}
	r.reserved(nums, m.ReservedNames())
	return nil
}

func (r *contract) enum(e protoreflect.EnumDescriptor) {
	r.heading(e)
	vals := e.Values()
	rows := make([][]string, 0, vals.Len())
	for i := range vals.Len() {
		v := vals.Get(i)
		rows = append(rows, []string{code(string(v.Name())), fmt.Sprint(v.Number()), describe(v, "")})
	}
	table(r.b, []string{"Value", "Number", "Description"}, rows)
	r.b.WriteString("\n")
	ranges := e.ReservedRanges()
	nums := make([][2]int32, ranges.Len())
	for i := range nums {
		nums[i] = [2]int32{int32(ranges.Get(i)[0]), int32(ranges.Get(i)[1])} // end inclusive
	}
	r.reserved(nums, e.ReservedNames())
}

// reserved writes the numbers (inclusive ranges) and names a type reserves:
// they are never used again, which keeps removed fields and values
// compatible.
func (r *contract) reserved(nums [][2]int32, names protoreflect.Names) {
	var line []string
	if len(nums) > 0 {
		parts := make([]string, len(nums))
		for i, n := range nums {
			parts[i] = fmt.Sprint(n[0])
			if n[1] != n[0] {
				parts[i] += fmt.Sprintf(" to %d", n[1])
			}
		}
		line = append(line, "Reserved numbers: "+strings.Join(parts, ", ")+".")
	}
	if names.Len() > 0 {
		ns := make([]string, names.Len())
		for i := range ns {
			ns[i] = code(string(names.Get(i)))
		}
		line = append(line, "Reserved names: "+strings.Join(ns, ", ")+".")
	}
	if len(line) > 0 {
		r.b.WriteString(strings.Join(line, " ") + "\n\n")
	}
}

// fieldType renders a field's type: repeated, optional or a map, of a
// scalar kind or of a message or enum (linked when this page documents it).
// Proto3 has no groups.
func (r *contract) fieldType(f protoreflect.FieldDescriptor) string {
	switch {
	case f.IsMap():
		return "map from " + r.kind(f.MapKey()) + " to " + r.kind(f.MapValue())
	case f.Cardinality() == protoreflect.Repeated:
		return "repeated " + r.kind(f)
	case f.HasOptionalKeyword():
		return "optional " + r.kind(f)
	}
	return r.kind(f)
}

func (r *contract) kind(f protoreflect.FieldDescriptor) string {
	switch f.Kind() {
	case protoreflect.MessageKind:
		return r.typeRef(f.Message().FullName())
	case protoreflect.EnumKind:
		return r.typeRef(f.Enum().FullName())
	}
	return code(f.Kind().String())
}

// typeRef links a type this page documents to its heading, and names any
// other (a well-known type, say) in full.
func (r *contract) typeRef(full protoreflect.FullName) string {
	if h, ok := r.heads[full]; ok {
		return fmt.Sprintf("[%s](#%s)", code(h), anchor(h))
	}
	return code(string(full))
}

// describe renders a declaration's comments for a cell or a paragraph,
// after a deprecation and any other note.
func describe(d protoreflect.Descriptor, note string) string {
	var out []string
	// Every descriptor's options message has a deprecated field.
	if o, ok := d.Options().(interface{ GetDeprecated() bool }); ok && o.GetDeprecated() {
		out = append(out, "Deprecated.")
	}
	if note != "" {
		out = append(out, note)
	}
	if c := comments(d.ParentFile().SourceLocations().ByDescriptor(d)); c != "" {
		out = append(out, cell(c))
	}
	return strings.Join(out, " ")
}

// comments joins a declaration's leading comment and the comment after it
// on its line.
func comments(loc protoreflect.SourceLocation) string {
	return strings.TrimSpace(strings.TrimSpace(loc.LeadingComments) + " " + strings.TrimSpace(loc.TrailingComments))
}
