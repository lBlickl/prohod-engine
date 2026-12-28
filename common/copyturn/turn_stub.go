//go:build !linux

package copyturn

func Needed() bool {
	return false
}

func End() {
}
