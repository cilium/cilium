package bpf

import (
	"embed"
)

//go:embed *.o
var Collections embed.FS
