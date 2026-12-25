package v2rayxhttp

import (
	"bytes"
	"io"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUploadData(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	for _, most := range []int{1, 100, 1500, 65536} {
		var (
			data uploadData
			want []byte
		)
		for len(want) < 300*most && len(want) < maxUploadBacklog {
			piece := randomBytes(1 + random.Intn(most))
			data.append(piece)
			want = append(want, piece...)
			clear(piece) // the caller has it back
		}
		require.Equal(t, len(want), data.size)
		held := 0
		for _, piece := range data.pieces {
			held += cap(piece)
		}
		require.LessOrEqual(t, held, 2*data.size+maxUploadPiece)
		require.LessOrEqual(t, len(data.pieces), 20+data.size/(maxUploadPiece/4), "pieces of %d bytes at most", most)
		for range 2 { // a request may be sent again
			got, err := io.ReadAll(io.MultiReader(io.LimitReader(data.body(), int64(random.Intn(data.size))), bytes.NewReader(nil)))
			require.NoError(t, err)
			require.True(t, bytes.HasPrefix(want, got))
			got, err = io.ReadAll(data.body())
			require.NoError(t, err)
			require.True(t, bytes.Equal(want, got))
		}
	}
}
