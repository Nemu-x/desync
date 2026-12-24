package desync

import "fmt"

// InertPositions describes the TLSRec, Split and Random positions that cannot
// cut any ClientHello within the configured limits, for example "split -1"
// (absolute positions count from the first byte; only Fake.Prefix counts from
// the end) or "tlsrec 3" (inside the first record header). Validate accepts
// them, because they change nothing, but a configuration made of them sends
// the hello without that method, and Disorder and OOB without a split are not
// applied either. An application should show the result to its user.
func (o Options) InertPositions() []string {
	limits := o.ClientHello.limits()
	var inert []string
	for _, p := range o.TLSRec {
		if inertRange(p, p, recordHeaderLen, limits) {
			inert = append(inert, "tlsrec "+p.String())
		}
	}
	for _, p := range o.Split {
		if inertRange(p, p, 0, limits) {
			inert = append(inert, "split "+p.String())
		}
	}
	if o.Random == nil {
		return inert
	}
	// Random cuts fall between handshake bytes, never at or before the first.
	for _, c := range o.Random.TLSRec {
		if inertRange(c.From, c.To, recordHeaderLen, limits) {
			inert = append(inert, fmt.Sprintf("random tlsrec %s..%s", c.From, c.To))
		}
	}
	for _, c := range o.Random.Split {
		if inertRange(c.From, c.To, recordHeaderLen, limits) {
			inert = append(inert, fmt.Sprintf("random split %s..%s", c.From, c.To))
		}
	}
	return inert
}

// inertRange reports whether from..to lies outside every possible hello. An
// absolute cut must be after byte min; SNI-relative ones are bounded only by
// the handshake size, because the server name can be anywhere in it.
func inertRange(from, to Pos, min int, limits helloLimits) bool {
	if from.FromSNI {
		return to.Offset <= -limits.size || from.Offset >= limits.size
	}
	return to.Offset <= min || from.Offset >= limits.wireSize()
}
