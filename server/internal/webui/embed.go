// Package webui embeds the built frontend (web/dist is copied here by build.sh).
package webui

import "embed"

//go:embed all:dist
var Dist embed.FS
