package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	// The sample imports struct.proto. The contract's own imports are linked
	// by its Go stubs, which import the packages of the types they use.
	_ "google.golang.org/protobuf/types/known/structpb"
)

// sample is a contract with every construct the page renders. Comments are
// source locations: [4, i] is message i, [4, i, 2, j] its field j, [6, 0] the
// service, [6, 0, 2, 1] its second RPC, [5, 0] the enum, [12] the syntax line.
const sample = `
file: {
  name: "x/v1/x.proto" package: "x.v1" syntax: "proto3"
  dependency: "google/protobuf/struct.proto"
  message_type: {
    name: "Ask"
    field: { name: "id" number: 1 label: LABEL_OPTIONAL type: TYPE_STRING json_name: "id" }
    field: { name: "tags" number: 2 label: LABEL_REPEATED type: TYPE_STRING json_name: "tags" }
    field: { name: "attrs" number: 3 label: LABEL_REPEATED type: TYPE_MESSAGE type_name: ".x.v1.Ask.AttrsEntry" json_name: "attrs" }
    field: { name: "level" number: 4 label: LABEL_OPTIONAL type: TYPE_ENUM type_name: ".x.v1.Level" json_name: "level" }
    field: { name: "extra" number: 5 label: LABEL_OPTIONAL type: TYPE_MESSAGE type_name: ".google.protobuf.Struct" json_name: "extra" }
    field: { name: "limit" number: 6 label: LABEL_OPTIONAL type: TYPE_INT64 json_name: "limit" oneof_index: 1 proto3_optional: true }
    field: { name: "text" number: 7 label: LABEL_OPTIONAL type: TYPE_STRING json_name: "text" oneof_index: 0 }
    field: { name: "blob" number: 8 label: LABEL_OPTIONAL type: TYPE_BYTES json_name: "blob" oneof_index: 0 options: { deprecated: true } }
    field: { name: "part" number: 9 label: LABEL_REPEATED type: TYPE_MESSAGE type_name: ".x.v1.Ask.Part" json_name: "part" }
    nested_type: {
      name: "AttrsEntry"
      field: { name: "key" number: 1 label: LABEL_OPTIONAL type: TYPE_STRING json_name: "key" }
      field: { name: "value" number: 2 label: LABEL_OPTIONAL type: TYPE_MESSAGE type_name: ".x.v1.Ask.Part" json_name: "value" }
      options: { map_entry: true }
    }
    nested_type: { name: "Part" field: { name: "body" number: 1 label: LABEL_OPTIONAL type: TYPE_STRING json_name: "body" } }
    oneof_decl: { name: "payload" }
    oneof_decl: { name: "_limit" }
    reserved_range: { start: 10 end: 11 }
    reserved_range: { start: 20 end: 30 }
    reserved_name: "old"
  }
  message_type: { name: "Empty" }
  enum_type: {
    name: "Level"
    value: { name: "LEVEL_UNSPECIFIED" number: 0 }
    value: { name: "LEVEL_HIGH" number: 1 }
    reserved_range: { start: 2 end: 2 }
  }
  service: {
    name: "Asker"
    method: { name: "Ask" input_type: ".x.v1.Ask" output_type: ".x.v1.Empty" }
    method: { name: "Watch" input_type: ".x.v1.Empty" output_type: ".x.v1.Ask.Part" server_streaming: true options: { deprecated: true } }
  }
  source_code_info: {
    location: { path: [12] span: [0, 0, 18] leading_comments: " The x contract.\n" }
    location: { path: [4, 0] span: [1, 0, 2] leading_comments: " Ask asks | once.\n" }
    location: { path: [4, 0, 2, 0] span: [2, 0, 2] trailing_comments: " the ` + "`id`" + `, unique" }
    location: { path: [6, 0, 2, 1] span: [3, 0, 2] leading_comments: " Watch streams parts.\n" }
    location: { path: [5, 0] span: [4, 0, 2] leading_comments: " Level is how\n much.\n" }
  }
}`

// sampleSet returns the sample, after edit, and a repository root that
// holds its source file.
func sampleSet(t *testing.T, edit func(*descriptorpb.FileDescriptorProto)) (dir string, set *descriptorpb.FileDescriptorSet) {
	t.Helper()
	set = &descriptorpb.FileDescriptorSet{}
	if err := prototext.Unmarshal([]byte(sample), set); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(set.File[0])
	}
	dir = t.TempDir()
	src := filepath.Join(dir, protoRoot, "x", "v1", "x.proto")
	if err := os.MkdirAll(filepath.Dir(src), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, set
}

func TestContractPage(t *testing.T) {
	dir, set := sampleSet(t, nil)
	b, err := renderContract(dir, set)
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, want := range []string{
		"## x.v1\n\nThe x contract.\n\nDefined in [`contracts/proto/x/v1/x.proto`](../../contracts/proto/x/v1/x.proto).\n",
		"#### Asker\n",
		"| `Ask` | [`Ask`](#ask) | [`Empty`](#empty) |  |\n",
		"| `Watch` | [`Empty`](#empty) | stream [`Ask.Part`](#askpart) | Deprecated. Watch streams parts. |\n",
		"#### Ask\n\nAsk asks \\| once.\n\n",
		"| `id` | 1 | `string` | the `id`, unique |\n",
		"| `tags` | 2 | repeated `string` |  |\n",
		"| `attrs` | 3 | map from `string` to [`Ask.Part`](#askpart) |  |\n",
		"| `level` | 4 | [`Level`](#level) |  |\n",
		"| `extra` | 5 | `google.protobuf.Struct` |  |\n",
		"| `limit` | 6 | optional `int64` |  |\n",
		"| `text` | 7 | `string` | One of `payload`. |\n",
		"| `blob` | 8 | `bytes` | Deprecated. One of `payload`. |\n",
		"Reserved numbers: 10, 20 to 29. Reserved names: `old`.\n",
		"#### Ask.Part\n",
		"#### Empty\n\nNo fields.\n",
		"### Enums\n\n#### Level\n\nLevel is how much.\n\n",
		"| `LEVEL_HIGH` | 1 |  |\n\nReserved numbers: 2.\n",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q\n%s", want, page)
		}
	}
	if strings.Contains(page, "AttrsEntry") {
		t.Error("a map entry is a field's type, not a message to document")
	}
	if i, j := strings.Index(page, "#### Ask.Part"), strings.Index(page, "#### Empty"); i > j {
		t.Error("a nested message comes right after its parent")
	}
}

// Input the page cannot show fails the page instead of leaving a gap.
func TestContractRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*descriptorpb.FileDescriptorProto)
		want string
	}{
		"proto2": {func(f *descriptorpb.FileDescriptorProto) {
			f.Syntax = proto.String("proto2")
			ask := f.MessageType[0]
			ask.Field[5].OneofIndex, ask.Field[5].Proto3Optional = nil, nil
			ask.OneofDecl = ask.OneofDecl[:1]
		}, "only proto3 files are rendered"},
		"extension": {func(f *descriptorpb.FileDescriptorProto) {
			f.Dependency = append(f.Dependency, "google/protobuf/descriptor.proto")
			f.Extension = optionExtension()
		}, "extensions are not rendered"},
		"nested extension": {func(f *descriptorpb.FileDescriptorProto) {
			f.Dependency = append(f.Dependency, "google/protobuf/descriptor.proto")
			f.MessageType[1].Extension = optionExtension()
		}, "x.v1.Empty: extensions are not rendered"},
		"shared anchor": {func(f *descriptorpb.FileDescriptorProto) {
			// AskPart and Ask.Part both make #askpart.
			f.MessageType = append(f.MessageType, &descriptorpb.DescriptorProto{Name: proto.String("AskPart")})
		}, "would share the heading anchor #askpart"},
		"missing source": {func(f *descriptorpb.FileDescriptorProto) { f.Name = proto.String("y/v1/y.proto") }, "its source"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, set := sampleSet(t, c.edit)
			_, err := renderContract(dir, set)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// optionExtension declares a field option, the one kind of extension proto3
// allows.
func optionExtension() []*descriptorpb.FieldDescriptorProto {
	return []*descriptorpb.FieldDescriptorProto{{Name: proto.String("sensitive"), Number: proto.Int32(50000),
		Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), Type: descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(),
		Extendee: proto.String(".google.protobuf.FieldOptions"), JsonName: proto.String("sensitive")}}
}

// The committed descriptor set matches the Go stubs, comments aside; a
// structural change made without `make proto` fails the page.
func TestMatchStubs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(root, descriptorSet))
	if err != nil {
		t.Fatal(err)
	}
	set := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(raw, set); err != nil {
		t.Fatal(err)
	}
	if err := matchStubs(set, protoregistry.GlobalFiles); err != nil {
		t.Fatal(err)
	}
	if set.File[0].GetSourceCodeInfo() == nil {
		t.Error("the descriptor set carries no comments")
	}
	comments := proto.Clone(set).(*descriptorpb.FileDescriptorSet)
	comments.File[0].SourceCodeInfo.Location[0].LeadingComments = proto.String(" another comment\n")
	if err := matchStubs(comments, protoregistry.GlobalFiles); err != nil {
		t.Errorf("a comment change is not a mismatch: %v", err)
	}
	renamed := proto.Clone(set).(*descriptorpb.FileDescriptorSet)
	renamed.File[0].MessageType[0].Field[0].Name = proto.String("renamed")
	if err := matchStubs(renamed, protoregistry.GlobalFiles); err == nil {
		t.Error("a renamed field matched the stubs")
	}
	other := proto.Clone(set).(*descriptorpb.FileDescriptorSet)
	other.File[0].Name = proto.String("cigua/plugin/v9/plugin.proto")
	if err := matchStubs(other, protoregistry.GlobalFiles); err == nil {
		t.Error("a file without stubs matched")
	}
}
