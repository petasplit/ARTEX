//go:build windows && artex_embedded_runtime

package bundledruntime

import _ "embed"

// Generated ONLY by the self-contained Windows CI job from pinned Python,
// Playwright, browser and skill inputs. Never commit the archive to Git.
//go:embed payload/windows-amd64.zip
var windowsPayload []byte

func payload() []byte { return windowsPayload }
