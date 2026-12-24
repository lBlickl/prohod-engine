package urltestgroup

import (
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

func taggedMembers(tags ...string) []adapter.Outbound {
	var members []adapter.Outbound
	for _, tag := range tags {
		members = append(members, newTestMember(C.TypeSOCKS, tag, dialWorking))
	}
	return members
}

func numberedTags(format string, count int) []string {
	var tags []string
	for i := 1; i <= count; i++ {
		tags = append(tags, fmt.Sprintf(format, i))
	}
	return tags
}

// The devices of a home network are spread evenly over servers whose names differ in the last
// character only: each server gets its share of the 253 addresses, give or take three standard deviations
// of a fair draw. When a server goes, its devices and no others move, and the rest shares them.
func TestRendezvousSpreadsNumberedNames(t *testing.T) {
	const devices = 253
	for _, tags := range [][]string{
		numberedTags("NL-%d", 3),
		numberedTags("Germany %d", 3),
		numberedTags("NL-%d", maxBalanceSize),
		numberedTags("DE-%02d", maxBalanceSize),
	} {
		t.Run(fmt.Sprint(tags[0], " to ", len(tags)), func(t *testing.T) {
			spread := func(members []adapter.Outbound) (map[string]string, map[string]int) {
				given, counts := make(map[string]string), make(map[string]int)
				for i := 2; i < 2+devices; i++ {
					source := fmt.Sprint("192.168.1.", i)
					given[source] = rendezvous(source, members).Tag()
					counts[given[source]]++
				}
				share := 1 / float64(len(members))
				allowed := 3 * math.Sqrt(devices*share*(1-share))
				for _, member := range members {
					require.InDelta(t, devices*share, counts[member.Tag()], allowed, "%s of %v", member.Tag(), counts)
				}
				return given, counts
			}
			members := taggedMembers(tags...)
			given, _ := spread(members)
			for i, gone := range members {
				left, _ := spread(slices.Delete(slices.Clone(members), i, i+1))
				for source, member := range given {
					if member != gone.Tag() {
						require.Equal(t, member, left[source], "%s moved when %s went", source, gone.Tag())
					}
				}
			}
		})
	}
}

// The member an address falls on stays the same from one release to the next: another formula gives the
// devices of every house another server, and the sites they are logged in to see another address. The
// values are computed outside of Go; the order of the members does not matter.
func TestRendezvousStays(t *testing.T) {
	members := taggedMembers("NL-1", "NL-2", "NL-3")
	for source, member := range map[string]string{
		"192.168.1.2": "NL-2", "192.168.1.3": "NL-1", "192.168.1.4": "NL-1", "192.168.1.5": "NL-3",
		"192.168.1.6": "NL-2", "192.168.1.7": "NL-2", "192.168.1.8": "NL-2", "192.168.1.9": "NL-2",
		"192.168.1.10": "NL-2", "192.168.1.11": "NL-1", "192.168.1.12": "NL-2", "192.168.1.13": "NL-2",
		"fd00::2": "NL-2",
	} {
		require.Equal(t, member, rendezvous(source, members).Tag(), source)
		require.Equal(t, member, rendezvous(source, []adapter.Outbound{members[2], members[0], members[1]}).Tag(), source)
	}
}
