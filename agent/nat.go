package agent

import (
	"context"
	"net"
)

// peerNetInfo captures a peer's validated PS3 NAT type (1=Open, 2=Moderate, 3=Strict, 0=Unknown)
// and any known public/RFC1918 IPv4 addresses for same-LAN exception checks.
type peerNetInfo struct {
	nat    byte
	pubIP  net.IP
	privIP net.IP
}

func validNAT(n byte) byte {
	if n >= 1 && n <= 3 {
		return n
	}
	return 0
}

// parseNATType reads PS3 NAT type from element 0x13 (valid range 1..3; 0/absent/invalid = Unknown).
func parseNATType(el map[uint16][]byte) byte {
	if v := el[0x13]; len(v) == 1 {
		return validNAT(v[0])
	}
	return 0
}

func isRFC1918(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	switch {
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return true
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	default:
		return false
	}
}

func sameSlash24(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 == nil || b4 == nil || !isRFC1918(a4) || !isRFC1918(b4) {
		return false
	}
	return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2]
}

func usableIPv4(ip net.IP) net.IP {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsUnspecified() || ip4.IsLoopback() {
		return nil
	}
	out := make(net.IP, 4)
	copy(out, ip4)
	return out
}

func remoteIPv4(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	if ta, ok := addr.(*net.TCPAddr); ok {
		return usableIPv4(ta.IP)
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	return usableIPv4(net.ParseIP(host))
}

func classifyIPv4(ip net.IP, dst *peerNetInfo) {
	ip4 := usableIPv4(ip)
	if ip4 == nil {
		return
	}
	if isRFC1918(ip4) {
		if dst.privIP == nil {
			dst.privIP = ip4
		}
	} else if dst.pubIP == nil {
		dst.pubIP = ip4
	}
}

func extractPeerNet(el map[uint16][]byte, remote net.Addr) peerNetInfo {
	info := peerNetInfo{nat: parseNATType(el)}
	if v := el[0x6e]; len(v) == 4 {
		classifyIPv4(net.IP(v), &info)
	}
	classifyIPv4(remoteIPv4(remote), &info)
	return info
}

func mergePeerNet(primary, fallback peerNetInfo) peerNetInfo {
	out := primary
	if out.nat == 0 {
		out.nat = validNAT(fallback.nat)
	}
	if out.pubIP == nil {
		out.pubIP = fallback.pubIP
	}
	if out.privIP == nil {
		out.privIP = fallback.privIP
	}
	return out
}

func sameLAN(a, b peerNetInfo) bool {
	aPub, bPub := usableIPv4(a.pubIP), usableIPv4(b.pubIP)
	aPriv, bPriv := usableIPv4(a.privIP), usableIPv4(b.privIP)
	if aPub != nil && bPub != nil {
		if !aPub.Equal(bPub) {
			return false
		}
		if aPriv != nil && bPriv != nil {
			return sameSlash24(aPriv, bPriv)
		}
		return true
	}
	if aPriv != nil && bPriv != nil {
		return sameSlash24(aPriv, bPriv)
	}
	return false
}

// ps3PeerNATCompatible enforces PS3 P2P NAT compatibility:
//   - Type 0 (Unknown) fails open.
//   - Type 1 (Open) is compatible with all types.
//   - Type 2 (Moderate) is compatible with Type 1 and Type 2.
//   - Type 3 (Strict) is incompatible with Type 2 and Type 3 unless both peers share the same LAN
//     (same public IP + same /24 RFC1918 private subnet when known).
func ps3PeerNATCompatible(a, b peerNetInfo) bool {
	na, nb := validNAT(a.nat), validNAT(b.nat)
	if na == 0 || nb == 0 || na == 1 || nb == 1 {
		return true
	}
	if na == 2 && nb == 2 {
		return true
	}
	return sameLAN(a, b)
}

func (a *Agent) recordPeerNet(account string, info peerNetInfo) {
	if account == "" {
		return
	}
	if info.nat == 0 && info.pubIP == nil && info.privIP == nil {
		return
	}
	prev := a.lookupPeerNet(account)
	merged := mergePeerNet(info, prev)
	a.peerNet.Store(account, merged)
}

func (a *Agent) lookupPeerNet(account string) peerNetInfo {
	if account == "" {
		return peerNetInfo{}
	}
	if v, ok := a.peerNet.Load(account); ok {
		return v.(peerNetInfo)
	}
	return peerNetInfo{}
}

func (a *Agent) memberPeerNet(m RoomMember) peerNetInfo {
	info := peerNetInfo{nat: validNAT(m.NAT)}
	if len(m.Addr) == 4 {
		classifyIPv4(net.IP(m.Addr), &info)
	}
	return mergePeerNet(info, a.lookupPeerNet(m.Account))
}

// roomNATCompatible verifies self is NAT-compatible with ALL existing members of room (host + participants).
func (a *Agent) roomNATCompatible(ctx context.Context, selfAccount string, self peerNetInfo, room RoomInfo, fetchMembers bool) bool {
	if validNAT(self.nat) == 0 || validNAT(self.nat) == 1 {
		return true
	}
	members := room.MemberList
	if fetchMembers && a.Rooms != nil {
		viewer := room.Owner
		if viewer == "" {
			viewer = selfAccount
		}
		if fetched, err := a.Rooms.Members(ctx, room.ID, viewer); err == nil && len(fetched) > 0 {
			members = fetched
		}
	}
	for _, m := range members {
		if m.Account != "" && m.Account == selfAccount {
			continue
		}
		if !ps3PeerNATCompatible(self, a.memberPeerNet(m)) {
			return false
		}
	}
	return true
}
