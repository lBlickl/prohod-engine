package sharelink

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const trustTunnelLinkVersion = 2

const (
	trustTunnelFieldVersion uint64 = iota
	trustTunnelFieldHostname
	trustTunnelFieldAddress
	trustTunnelFieldCustomSNI
	trustTunnelFieldHasIPv6
	trustTunnelFieldUsername
	trustTunnelFieldPassword
	trustTunnelFieldSkipVerification
	trustTunnelFieldCertificate
	trustTunnelFieldUpstreamProtocol
	trustTunnelFieldAntiDPI
	trustTunnelFieldClientRandomPrefix
	trustTunnelFieldName
	trustTunnelFieldDNSUpstreams
	trustTunnelFieldSubscriptionURL
	trustTunnelFieldClientRandomAuthKey
)

const (
	trustTunnelProtocolHTTP2 = 1
	trustTunnelProtocolHTTP3 = 2
)

type trustTunnelLink struct {
	hostname            string
	addresses           []string
	customSNI           string
	username            string
	password            string
	skipVerification    bool
	certificate         []byte
	http3               bool
	antiDPI             bool
	name                string
	subscriptionURL     string
	clientRandomAuthKey string
}

func (d *decoder) trustTunnel() (any, error) {
	body, fragment, _ := strings.Cut(d.body, "#")
	encoded, found := strings.CutPrefix(body, "?")
	if !found {
		return nil, E.New("TrustTunnel link without its settings after tt://?")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil {
		return nil, E.Cause(err, "decode TrustTunnel link")
	}
	parsed, err := readTrustTunnelLink(payload)
	if err != nil {
		return nil, E.Cause(err, "read TrustTunnel link")
	}
	if parsed.clientRandomAuthKey != "" {
		return nil, E.New("TrustTunnel link with client_random_auth_key: the endpoint admits only clients that derive their TLS client_random from the key, which sing-box does not do")
	}
	var missing []string
	for _, field := range []struct {
		name  string
		empty bool
	}{
		{"hostname", parsed.hostname == ""},
		{"address", len(parsed.addresses) == 0},
		{"username", parsed.username == ""},
		{"password", parsed.password == ""},
	} {
		if field.empty {
			missing = append(missing, field.name)
		}
	}
	if len(missing) > 0 {
		if parsed.subscriptionURL != "" {
			return nil, E.New("TrustTunnel link that only names a subscription, without a server of its own")
		}
		return nil, E.New("TrustTunnel link without ", strings.Join(missing, ", "))
	}
	host, portText, err := net.SplitHostPort(parsed.addresses[0])
	if err != nil {
		return nil, E.Cause(err, "TrustTunnel address")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, E.New("TrustTunnel address: invalid port")
	}

	tlsOptions := &option.OutboundTLSOptions{
		Enabled:  true,
		Insecure: parsed.skipVerification,
		Fragment: parsed.antiDPI && !parsed.http3,
	}
	serverName := parsed.hostname
	if parsed.customSNI != "" {
		serverName = parsed.customSNI
	}
	if serverName != host {
		tlsOptions.ServerName = serverName
	}
	if len(parsed.certificate) > 0 {
		certificates, err := x509.ParseCertificates(parsed.certificate)
		if err != nil {
			return nil, E.Cause(err, "TrustTunnel certificate")
		}
		if parsed.customSNI != "" {
			publicKey, err := x509.MarshalPKIXPublicKey(certificates[0].PublicKey)
			if err != nil {
				return nil, E.Cause(err, "TrustTunnel certificate")
			}
			keyHash := sha256.Sum256(publicKey)
			tlsOptions.CertificatePublicKeySHA256 = [][]byte{keyHash[:]}
		} else {
			for _, certificate := range certificates {
				block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
				tlsOptions.Certificate = append(tlsOptions.Certificate, strings.Split(strings.TrimSpace(string(block)), "\n")...)
			}
		}
	}
	d.tag = parsed.name
	if fragment != "" {
		if tag, unescapeErr := url.PathUnescape(fragment); unescapeErr == nil {
			d.tag = tag
		} else {
			d.tag = fragment
		}
	}
	return &option.TrustTunnelOutboundOptions{
		ServerOptions:               option.ServerOptions{Server: host, ServerPort: uint16(port)},
		Username:                    parsed.username,
		Password:                    parsed.password,
		QUIC:                        parsed.http3,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: tlsOptions},
	}, nil
}

func readTrustTunnelLink(payload []byte) (trustTunnelLink, error) {
	var parsed trustTunnelLink
	for len(payload) > 0 {
		field, size, err := quicvarint.Parse(payload)
		if err != nil {
			return parsed, E.Cause(err, "field tag")
		}
		payload = payload[size:]
		length, size, err := quicvarint.Parse(payload)
		if err != nil {
			return parsed, E.Cause(err, "field length")
		}
		payload = payload[size:]
		if length > uint64(len(payload)) {
			return parsed, E.New("field ", field, " is cut short")
		}
		value := payload[:length]
		payload = payload[length:]
		switch field {
		case trustTunnelFieldVersion:
			version, err := readTrustTunnelNumber(value)
			if err != nil {
				return parsed, E.Cause(err, "version")
			}
			if version > trustTunnelLinkVersion {
				return parsed, E.New("format version ", version, " is newer than ", trustTunnelLinkVersion)
			}
		case trustTunnelFieldHostname:
			parsed.hostname = string(value)
		case trustTunnelFieldAddress:
			parsed.addresses = append(parsed.addresses, string(value))
		case trustTunnelFieldCustomSNI:
			parsed.customSNI = string(value)
		case trustTunnelFieldUsername:
			parsed.username = string(value)
		case trustTunnelFieldPassword:
			parsed.password = string(value)
		case trustTunnelFieldSkipVerification:
			if parsed.skipVerification, err = readTrustTunnelBool(value); err != nil {
				return parsed, E.Cause(err, "skip_verification")
			}
		case trustTunnelFieldCertificate:
			parsed.certificate = value
		case trustTunnelFieldUpstreamProtocol:
			protocol, err := readTrustTunnelNumber(value)
			if err != nil {
				return parsed, E.Cause(err, "upstream_protocol")
			}
			switch protocol {
			case trustTunnelProtocolHTTP2:
				parsed.http3 = false
			case trustTunnelProtocolHTTP3:
				parsed.http3 = true
			default:
				return parsed, E.New("unknown upstream_protocol ", protocol)
			}
		case trustTunnelFieldAntiDPI:
			if parsed.antiDPI, err = readTrustTunnelBool(value); err != nil {
				return parsed, E.Cause(err, "anti_dpi")
			}
		case trustTunnelFieldName:
			parsed.name = string(value)
		case trustTunnelFieldSubscriptionURL:
			parsed.subscriptionURL = string(value)
		case trustTunnelFieldClientRandomAuthKey:
			parsed.clientRandomAuthKey = string(value)
		}
	}
	return parsed, nil
}

func readTrustTunnelNumber(value []byte) (uint64, error) {
	number, size, err := quicvarint.Parse(value)
	if err != nil {
		return 0, err
	}
	if size != len(value) {
		return 0, E.New("malformed number")
	}
	return number, nil
}

func readTrustTunnelBool(value []byte) (bool, error) {
	if len(value) != 1 || value[0] > 1 {
		return false, E.New("malformed flag")
	}
	return value[0] == 1, nil
}
