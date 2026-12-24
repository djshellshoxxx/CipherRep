//go:build cipherrep_pkgconfig

package cipherrep

// The linker search path and library come from cipherrep.pc, which
// tools/install_native.py writes.

/*
#cgo pkg-config: cipherrep
*/
import "C"
