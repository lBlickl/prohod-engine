//go:build podkop_slim && prohod_servers

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
)

func registerNonPodkopInbounds(registry *inbound.Registry) {
	socks.RegisterInbound(registry)
	http.RegisterInbound(registry)
	shadowsocks.RegisterInbound(registry)
	vmess.RegisterInbound(registry)
	trojan.RegisterInbound(registry)
	vless.RegisterInbound(registry)
	anytls.RegisterInbound(registry)
	registerProhodServersQUICInbounds(registry)

	stubInbound(registry, C.TypeTun)
	stubInbound(registry, C.TypeRedirect)
	stubInbound(registry, C.TypeSnell)
	stubInbound(registry, C.TypeNaive)
	stubInbound(registry, C.TypeShadowTLS)
	stubInbound(registry, C.TypeHysteria)
}
