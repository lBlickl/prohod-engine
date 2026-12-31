//go:build podkop_slim && !prohod_servers

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
)

func registerNonPodkopInbounds(registry *inbound.Registry) {
	stubInbound(registry, C.TypeTun)
	stubInbound(registry, C.TypeRedirect)
	stubInbound(registry, C.TypeSOCKS)
	stubInbound(registry, C.TypeHTTP)
	stubInbound(registry, C.TypeShadowsocks)
	stubInbound(registry, C.TypeSnell)
	stubInbound(registry, C.TypeVMess)
	stubInbound(registry, C.TypeTrojan)
	stubInbound(registry, C.TypeNaive)
	stubInbound(registry, C.TypeShadowTLS)
	stubInbound(registry, C.TypeVLESS)
	stubInbound(registry, C.TypeAnyTLS)
	stubInbound(registry, C.TypeHysteria)
	stubInbound(registry, C.TypeTUIC)
	stubInbound(registry, C.TypeHysteria2)
}
