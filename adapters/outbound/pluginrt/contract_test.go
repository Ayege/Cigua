package pluginrt

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/ayege/cigua/core/app"
)

// What a plugin author reads about DetectRequest, in the proto and the
// generated reference, states the caps the guard applies to each call.
func TestContractStatesTheDetectorCallCaps(t *testing.T) {
	comments := detectRequestComments(t)
	for field, wants := range map[string][]string{
		"grounding_context": {fmt.Sprintf("%d KiB", app.GroundingBytes>>10), app.AttrGroundingTruncated},
		"attributes":        {fmt.Sprintf("%d KiB", app.AttributeBytes>>10)},
		"query":             {fmt.Sprintf("%d KiB", app.QueryBytes>>10)},
	} {
		for _, want := range wants {
			if !strings.Contains(comments[field], want) {
				t.Errorf("the comment of DetectRequest.%s does not state %q: %q", field, want, comments[field])
			}
		}
	}
}

// detectRequestComments are the comments of DetectRequest's fields, by
// field name, from the descriptor set the reference page is generated from.
func detectRequestComments(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../../../contracts/gen/descriptor-set.binpb")
	if err != nil {
		t.Fatal(err)
	}
	set := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(raw, set); err != nil {
		t.Fatal(err)
	}
	// The path of a field's comment in SourceCodeInfo: 4 is a file's
	// message_type, 2 a message's field.
	out := map[string]string{}
	for _, f := range set.GetFile() {
		for i, m := range f.GetMessageType() {
			if m.GetName() != "DetectRequest" {
				continue
			}
			for j, field := range m.GetField() {
				for _, loc := range f.GetSourceCodeInfo().GetLocation() {
					if slices.Equal(loc.GetPath(), []int32{4, int32(i), 2, int32(j)}) {
						text := loc.GetLeadingComments() + " " + loc.GetTrailingComments()
						out[field.GetName()] = strings.Join(strings.Fields(text), " ")
					}
				}
			}
		}
	}
	return out
}
