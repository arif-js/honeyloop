package web

import "embed"

// FS embeds the admin dashboard HTML templates and static assets into the binary.
//
//go:embed templates/*.html static/*
var FS embed.FS
