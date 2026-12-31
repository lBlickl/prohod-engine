//go:build !with_mieru

package sharelink

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSharelinkMieruNotIncluded(t *testing.T) {
	t.Parallel()
	for _, link := range []string{
		"mierus://alice:s3cret@mieru.example?profile=p&port=443&protocol=TCP",
		"mieru://AAAA",
	} {
		_, _, err := Decode(link)
		require.ErrorContains(t, err, "mieru is not included in this build, rebuild with -tags with_mieru")
	}
}
