package libfido2

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestFreeSecretWipesBeforeFree(t *testing.T) {
	pin := "123456"
	p := cStringOrNil(pin)
	require.Equal(t, []byte(pin), (*[64]byte)(unsafe.Pointer(p))[:len(pin)])

	var seen []byte
	free := cFree
	defer func() { cFree = free }()
	cFree = func(q unsafe.Pointer) {
		seen = append([]byte(nil), (*[64]byte)(q)[:len(pin)]...)
		free(q)
	}

	freeSecret(p, len(pin))
	require.Equal(t, make([]byte, len(pin)), seen)

	freeSecret(cStringOrNil(""), 0)
}
