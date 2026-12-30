package personas

import "embed"

// FS embeds the built-in Honeyloop YAML personas into the binary.
//
//go:embed *.yaml
var FS embed.FS
