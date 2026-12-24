package listener

// udpReceiveBuffer is the receive buffer of the UDP sockets that carry clients' packets, as
// the kernel accounts it (sk_rcvbuf): of the listener and of the dialers' sockets. What
// arrives while the engine is busy or not scheduled waits there, and what finds it full is
// dropped without a word. Each packet is charged with all the memory it takes, a page and more
// with many network cards, so the default of 212992 bytes held 39 datagrams of 1200 bytes on
// an OpenWrt machine: 4 ms of a stream of 100 Mbit/s, less than the pauses of a busy router,
// and less than one burst of a QUIC sender (64 datagrams). This one held 460. It is a limit,
// not memory set aside.
const udpReceiveBuffer = 2 << 20
