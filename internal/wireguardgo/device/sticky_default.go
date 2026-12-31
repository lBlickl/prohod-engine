//go:build !linux

package device

import (
	"github.com/sagernet/sing-box/internal/wireguardgo/conn"
	"github.com/sagernet/sing-box/internal/wireguardgo/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
