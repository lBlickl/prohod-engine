//go:build !with_mieru

package sharelink

import (
	E "github.com/sagernet/sing/common/exceptions"
)

func (d *decoder) mieru() (any, error) {
	return nil, E.New("mieru is not included in this build, rebuild with -tags with_mieru")
}
