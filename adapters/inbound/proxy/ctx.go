package proxy

import (
	"context"
	"net/http"
)

func contextWith(r *http.Request, s *state) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, s)
}
