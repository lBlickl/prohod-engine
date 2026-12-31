//go:build prohod_servers && with_quic

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/tuic"
)

func registerProhodServersQUICInbounds(registry *inbound.Registry) {
	hysteria2.RegisterInbound(registry)
	tuic.RegisterInbound(registry)
}
