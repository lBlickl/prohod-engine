package dialer

import "github.com/sagernet/sing-box/common/listener"

// controlUDPReceiveBuffer gives the sockets of outbounds the receive buffer of the listener's:
// what a download brings waits in them.
var controlUDPReceiveBuffer = listener.UDPReceiveBuffer
