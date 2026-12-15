package sv2

// libsv2.a is copied next to this file by scripts/generate-linux.sh and
// scripts/generate-macos.sh. To link an archive kept elsewhere, add its
// directory with CGO_LDFLAGS=-L/path/to/dir.

// #cgo LDFLAGS: -L${SRCDIR} -lsv2
// #cgo linux LDFLAGS: -lm -ldl
// #cgo darwin LDFLAGS: -liconv -lm
import "C"
