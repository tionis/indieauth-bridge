package bridgehttp

import (
	"regexp"
	"testing"
)

var managedHandlePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9._-]*[a-z0-9])?)?$`)

func FuzzNormalizeManagedHandle(f *testing.F) {
	for _, seed := range []string{"Eric", "éric", "  eric  ", "a..b", "-._x_.-", "名前", "e‮ric", "x" + string(rune(0x10ffff))} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		handle := normalizeManagedHandle(value)
		if len(handle) > managedHandleMaxLength {
			t.Fatalf("%q -> %q longer than %d", value, handle, managedHandleMaxLength)
		}
		if !managedHandlePattern.MatchString(handle) {
			t.Fatalf("%q -> %q is not a valid handle", value, handle)
		}
		if again := normalizeManagedHandle(handle); again != handle {
			t.Fatalf("normalisation is not stable: %q -> %q -> %q", value, handle, again)
		}
	})
}
