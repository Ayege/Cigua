package findingstore

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// BenchmarkPutCallers measures callers that publish one record at a time
// (one guard request each) over one collection. Every Put returns only once
// its record is on disk. ns/op is the wall time per Put over all callers:
// with one fsync per Put it does not fall as callers are added; with the
// callers sharing an fsync it does.
func BenchmarkPutCallers(b *testing.B) {
	for _, callers := range []int{1, 8, 64} {
		b.Run(fmt.Sprintf("callers=%d", callers), func(b *testing.B) {
			c := openFindings(b, b.TempDir(), testCatalog())
			defer func() { _ = c.Close() }()
			var n atomic.Int64
			var wg sync.WaitGroup
			b.ResetTimer()
			for g := 0; g < callers; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for int(n.Add(1)) <= b.N {
						i := int(n.Load())
						f := domain.Finding{ID: fmt.Sprintf("f-%d", i), DetectionID: "CG-PI-001", Severity: domain.SeverityHigh,
							Time: base.Add(time.Duration(i) * time.Millisecond), Attributes: map[string]string{app.AttrAgent: "spiffe://a/b"}}
						if err := c.Put(context.Background(), f); err != nil {
							b.Error(err)
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}
