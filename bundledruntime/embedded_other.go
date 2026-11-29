//go:build !windows || !artex_embedded_runtime

package bundledruntime

// Standard portable builds have no embedded Python/browser resources.
func payload() []byte { return nil }
