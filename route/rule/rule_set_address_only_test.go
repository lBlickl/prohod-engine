package rule_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A rule-set of addresses only in a DNS rule that is matched before the response
// (podkop-engine, dns/address_only_rule_set.go): it can match no query there, and
// sing-box 1.14 refused it. As a remote set it was downloaded, refused, and downloaded
// again every few seconds for ever; with its content known at the start (an inline or a
// local set, a remote one from the cache file) the box did not start. It is taken now,
// matches nothing, and the log tells it once.

const addressOnlyList = `{"version":3,"rules":[{"ip_cidr":["10.0.0.0/8"]}]}`

// podkop's rules: a query_type rule pins the non-legacy mode, and the lists go to a
// server by a rule without match_response.
const addressOnlyDNSRules = `{"action": "reject", "query_type": "HTTPS"}, {"rule_set": ["list"], "action": "route", "server": "dns-x"}`

func TestAddressOnlyRemoteRuleSetIsTaken(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(addressOnlyList))
	}))
	t.Cleanup(server.Close)
	logs := &memLog{}
	instance := startBox(t, startEmptyConfig(server.URL, addressOnlyDNSRules), logs)
	ruleSet, loaded := instance.Router().RuleSet("list")
	require.True(t, loaded)
	metadata := ruleSet.Metadata()
	require.True(t, metadata.ContainsIPCIDRRule && !metadata.ContainsNonIPCIDRRule, "the content of the set is in use")
	require.Equal(t, int32(1), requests.Load(), logs.dump())
	require.Equal(t, 0, logs.count("Legacy Address Filter Fields"), logs.dump())
	require.Equal(t, 1, logs.count("rule-set list holds addresses only"), logs.dump())
}

func TestAddressOnlyInlineRuleSetStarts(t *testing.T) {
	logs := &memLog{}
	startBox(t, `{
  "log": {"level": "debug"},
  "dns": {
    "servers": [{"type": "udp", "tag": "dns-x", "server": "127.0.0.1", "server_port": 1}],
    "rules": [`+addressOnlyDNSRules+`]
  },
  "route": {
    "rule_set": [{"type": "inline", "tag": "list", "rules": [{"ip_cidr": ["10.0.0.0/8"]}]}],
    "rules": [{"rule_set": ["list"], "outbound": "direct"}],
    "final": "direct"
  },
  "outbounds": [{"type": "direct", "tag": "direct"}]
}`, logs)
	require.Equal(t, 1, logs.count("rule-set list holds addresses only"), logs.dump())
}

// A rule with rule_set_ip_cidr_match_source compares the addresses with the source of the query,
// which is known before the response: such a rule works (sing-box refused it at the start until
// 1.14.12), and the log does not say that the set matches nothing.
func TestAddressOnlyRuleSetOfSources(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		cidr  string
		rcode int
	}{
		{"the source is in the set", "127.0.0.0/8", dns.RcodeNameError},
		{"the source is not in the set", "10.0.0.0/8", dns.RcodeRefused},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			logs := &memLog{}
			startBox(t, `{
  "log": {"level": "debug"},
  "inbounds": [{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 0}],
  "dns": {
    "servers": [{"type": "udp", "tag": "dns-x", "server": "127.0.0.1", "server_port": 1}],
    "rules": [
      {"action": "reject", "query_type": "HTTPS"},
      {"rule_set": ["list"], "rule_set_ip_cidr_match_source": true, "action": "predefined", "rcode": "NXDOMAIN"},
      {"query_type": "A", "action": "predefined", "rcode": "REFUSED"}
    ]
  },
  "route": {
    "rule_set": [{"type": "inline", "tag": "list", "rules": [{"ip_cidr": ["`+testCase.cidr+`"]}]}],
    "rules": [{"inbound": "dns-in", "action": "hijack-dns"}],
    "final": "direct"
  },
  "outbounds": [{"type": "direct", "tag": "direct"}]
}`, logs)
			// the kernel chooses the port: one that is chosen before may belong to somebody else by then
			address := regexp.MustCompile(`udp server started at (\S+)`).FindStringSubmatch(logs.dump())
			require.NotNil(t, address, logs.dump())
			query := new(dns.Msg)
			query.SetQuestion("name.example.", dns.TypeA)
			response, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(query, address[1])
			require.NoError(t, err, logs.dump())
			require.Equal(t, testCase.rcode, response.Rcode, logs.dump())
			require.Equal(t, 0, logs.count("holds addresses only"), logs.dump())
		})
	}
}
