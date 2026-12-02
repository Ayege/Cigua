package catalog

import (
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
)

// Every shipped view parses against its registry and names real columns.
func TestViewsAreValid(t *testing.T) {
	ff, df := app.FindingFields(Default()), app.DecisionFields()
	for _, v := range Views() {
		var err error
		var has func(string) bool
		if v.Collection == "findings" {
			_, err = ff.Parse(v.Query, time.Now())
			has = func(n string) bool { _, ok := ff.Lookup(n); return ok }
		} else {
			_, err = df.Parse(v.Query, time.Now())
			has = func(n string) bool { _, ok := df.Lookup(n); return ok }
		}
		if err != nil {
			t.Errorf("view %s: %v", v.Name, err)
		}
		for _, c := range v.Columns {
			if !has(c) {
				t.Errorf("view %s: unknown column %s", v.Name, c)
			}
		}
	}
	if _, ok := View("pending-approvals"); !ok {
		t.Fatal("lookup by name")
	}
	if _, err := ParseViews([]byte("views:\n  - {name: a, collection: other, query: x}\n")); err == nil {
		t.Fatal("a bad collection is refused")
	}
}
