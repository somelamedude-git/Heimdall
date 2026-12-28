package middleware

import (
	"context"
	"net/http"
	"time"
)

type Identity struct {
	DNSNames   []string
	CommonName string
	NotBefore  time.Time
	NotAfter   time.Time
}

type identityKey struct{}

func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

func IdentityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "Unauthorized access", http.StatusUnauthorized)
			return
		}

		clientCert := r.TLS.VerifiedChains[0][0]

		identity := Identity{
			DNSNames:   clientCert.DNSNames,
			CommonName: clientCert.Subject.CommonName,
			NotBefore:  clientCert.NotBefore,
			NotAfter:   clientCert.NotAfter,
		}

		ctx := context.WithValue(r.Context(), identityKey{}, identity)
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}
