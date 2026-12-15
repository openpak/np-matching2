package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"openpak/np-matching2/wire"
)

// hardeningRooms is a configurable Rooms double for testing NAT gating, error propagation,
// rollback, membership enforcement, and disconnect cleanup without requiring Postgres.
type hardeningRooms struct {
	mu           sync.Mutex
	searchList   []RoomInfo
	searchErr    error
	membersByID  map[string][]RoomMember
	membersErr   error
	room         JoinedRoom
	getRoomErr   error
	createErr    error
	joinErr      error
	leaveErr     error
	setDataErr   error
	setAttrsErr  error
	setBinErr    error
	kickErr      error
	joinCalls    int
	leaveCalls   []string // "room:account"
	heartbeats   []string
	publishedEP  map[string]struct{ addr []byte; nat byte }
	kickedCalls  []string
}

func (r *hardeningRooms) CreateRoom(context.Context, string, string, string, uint32, []byte, wire.RoomAttrs, []byte) (*Room, error) {
	if r.createErr != nil {
		return nil, r.createErr
	}
	return &Room{ID: "11111111-0000-0000-0000-000000000000", RoomID: 1<<48 | 0x111111110000, MemberNo: 1}, nil
}

func (r *hardeningRooms) LeaveRoom(_ context.Context, session, account string) error {
	r.mu.Lock()
	r.leaveCalls = append(r.leaveCalls, session+":"+account)
	err := r.leaveErr
	r.mu.Unlock()
	return err
}

func (r *hardeningRooms) SetRoomData(context.Context, string, string, []byte) error {
	return r.setDataErr
}

func (r *hardeningRooms) Heartbeat(_ context.Context, account string) {
	r.mu.Lock()
	r.heartbeats = append(r.heartbeats, account)
	r.mu.Unlock()
}

func (r *hardeningRooms) SearchRooms(context.Context, string, string, []string, uint32, []wire.SearchFilter) ([]RoomInfo, error) {
	if r.searchErr != nil {
		return nil, r.searchErr
	}
	return r.searchList, nil
}

func (r *hardeningRooms) JoinRoom(_ context.Context, session, account string, bin []byte) (*JoinedRoom, error) {
	r.mu.Lock()
	r.joinCalls++
	err := r.joinErr
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	ms := append([]RoomMember(nil), r.membersByID[session]...)
	ms = append(ms, RoomMember{No: uint32(len(ms) + 1), Account: account, Bin: bin})
	return &JoinedRoom{ID: session, RoomID: 1<<48 | 0x111111110000, MemberNo: uint32(len(ms)), Max: 8, Members: ms}, nil
}

func (r *hardeningRooms) GetRoom(context.Context, string, string) (*JoinedRoom, error) {
	if r.getRoomErr != nil {
		return nil, r.getRoomErr
	}
	cp := r.room
	return &cp, nil
}

func (r *hardeningRooms) SetRoomAttrs(context.Context, string, string, wire.RoomAttrs) error {
	return r.setAttrsErr
}

func (r *hardeningRooms) SetMemberBin(context.Context, string, string, string, []byte) error {
	return r.setBinErr
}

func (r *hardeningRooms) KickMember(_ context.Context, _, _, account string) error {
	if r.kickErr != nil {
		return r.kickErr
	}
	r.mu.Lock()
	r.kickedCalls = append(r.kickedCalls, account)
	r.mu.Unlock()
	return nil
}

func (r *hardeningRooms) SetEndpoints(_ context.Context, _, account string, addr []byte, nat byte) error {
	r.mu.Lock()
	if r.publishedEP == nil {
		r.publishedEP = map[string]struct{ addr []byte; nat byte }{}
	}
	r.publishedEP[account] = struct{ addr []byte; nat byte }{addr: append([]byte(nil), addr...), nat: nat}
	r.mu.Unlock()
	return nil
}

func (r *hardeningRooms) Members(_ context.Context, session, _ string) ([]RoomMember, error) {
	if r.membersErr != nil {
		return nil, r.membersErr
	}
	return r.membersByID[session], nil
}

func (r *hardeningRooms) Watch(context.Context, string, func(RoomEvent)) error { return nil }

type memKeyStore struct {
	mu      sync.Mutex
	keys    map[string][]byte
	putErr  error
	deleted []string
}

func newMemKeyStore() (*Store, *memKeyStore) {
	m := &memKeyStore{keys: map[string][]byte{}}
	st := &Store{
		putRoomKeyFn: func(_ context.Context, room, account string, key []byte) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.putErr != nil {
				return m.putErr
			}
			m.keys[room+":"+account] = append([]byte(nil), key...)
			return nil
		},
		getRoomKeyFn: func(_ context.Context, room, account string) ([]byte, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if k, ok := m.keys[room+":"+account]; ok {
				return append([]byte(nil), k...), nil
			}
			return nil, nil
		},
		deleteRoomKeyFn: func(_ context.Context, room, account string) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.keys, room+":"+account)
			m.deleted = append(m.deleted, room+":"+account)
			return nil
		},
	}
	return st, m
}

type mockConn struct {
	net.Conn
	remote net.Addr
	buf    bytes.Buffer
	wErr   error
}

func (m *mockConn) RemoteAddr() net.Addr { return m.remote }
func (m *mockConn) Write(p []byte) (int, error) {
	if m.wErr != nil {
		return 0, m.wErr
	}
	return m.buf.Write(p)
}

func newHardeningAgent(r *hardeningRooms, st *Store) (*Agent, *conn) {
	a := &Agent{
		Rooms: r,
		Store: st,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Account: accounts{
			links:     map[string]string{"host": "HostPS3", "p2": "Peer2", "me": "Joiner"},
			countries: map[string]string{"host": "us", "p2": "us", "me": "us"},
		},
	}
	c := &conn{
		stop: make(chan struct{}),
		sess: &Session{Account: "me", OnlineID: "Joiner", Key: bytes.Repeat([]byte{0x11}, 20)},
	}
	return a, c
}

func TestPS3NATCompatibilityMatrixAndSameLAN(t *testing.T) {
	ip := func(s string) net.IP { return net.ParseIP(s).To4() }
	cases := []struct {
		name string
		a, b peerNetInfo
		want bool
	}{
		{"unknown fails open with strict", peerNetInfo{nat: 0}, peerNetInfo{nat: 3}, true},
		{"strict fails open with unknown", peerNetInfo{nat: 3}, peerNetInfo{nat: 0}, true},
		{"invalid nat 4 treated as unknown", peerNetInfo{nat: 4}, peerNetInfo{nat: 3}, true},
		{"open with strict", peerNetInfo{nat: 1}, peerNetInfo{nat: 3}, true},
		{"moderate with moderate", peerNetInfo{nat: 2, pubIP: ip("203.0.113.1")}, peerNetInfo{nat: 2, pubIP: ip("198.51.100.2")}, true},
		{"strict with moderate different public IP rejected", peerNetInfo{nat: 3, pubIP: ip("203.0.113.1")}, peerNetInfo{nat: 2, pubIP: ip("198.51.100.2")}, false},
		{"moderate with strict different public IP rejected", peerNetInfo{nat: 2, pubIP: ip("203.0.113.1")}, peerNetInfo{nat: 3, pubIP: ip("198.51.100.2")}, false},
		{"strict with strict different public IP rejected", peerNetInfo{nat: 3, pubIP: ip("203.0.113.1")}, peerNetInfo{nat: 3, pubIP: ip("198.51.100.2")}, false},
		{"strict with moderate no IP rejected", peerNetInfo{nat: 3}, peerNetInfo{nat: 2}, false},
		{"strict with strict same public IP and same RFC1918 /24 allowed",
			peerNetInfo{nat: 3, pubIP: ip("203.0.113.1"), privIP: ip("192.168.1.10")},
			peerNetInfo{nat: 3, pubIP: ip("203.0.113.1"), privIP: ip("192.168.1.25")}, true},
		{"strict with moderate same public IP and different RFC1918 /24 rejected",
			peerNetInfo{nat: 3, pubIP: ip("203.0.113.1"), privIP: ip("192.168.1.10")},
			peerNetInfo{nat: 2, pubIP: ip("203.0.113.1"), privIP: ip("192.168.2.25")}, false},
		{"strict with moderate same public IP priv unknown allowed",
			peerNetInfo{nat: 3, pubIP: ip("203.0.113.1")},
			peerNetInfo{nat: 2, pubIP: ip("203.0.113.1")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ps3PeerNATCompatible(tc.a, tc.b); got != tc.want {
				t.Fatalf("ps3PeerNATCompatible(%+v, %+v) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestSearchAndJoinNATGatingChecksAllMembers(t *testing.T) {
	ctx := context.Background()
	roomID := uint64(1)<<48 | 0x111111110000
	roomIDBytes := binary.BigEndian.AppendUint64(nil, roomID)

	// Host is NAT 1 (Open), but participant p2 is NAT 2 (Moderate) on another public IP.
	// A NAT 3 (Strict) player must be filtered in Search AND rejected in Join BEFORE JoinRoom is called!
	r := &hardeningRooms{
		searchList: []RoomInfo{
			{
				ID:      "room-1",
				RoomID:  roomID,
				Owner:   "host",
				Network: "np",
				Max:     8,
				Members: 2,
				MemberList: []RoomMember{
					{No: 1, Account: "host", Owner: true, NAT: 1, Addr: []byte{203, 0, 113, 1}},
					{No: 2, Account: "p2", NAT: 2, Addr: []byte{198, 51, 100, 2}},
				},
			},
		},
		membersByID: map[string][]RoomMember{
			"room-1": {
				{No: 1, Account: "host", Owner: true, NAT: 1, Addr: []byte{203, 0, 113, 1}},
				{No: 2, Account: "p2", NAT: 2, Addr: []byte{198, 51, 100, 2}},
			},
		},
	}
	stStore, _ := newMemKeyStore()
	a, st := newHardeningAgent(r, stStore)

	// Search with NAT 3 (Strict) and different public IP -> room filtered out (0 results).
	sf := reply(t, a.searchRooms(ctx, a.log(), Title{}, st, frame(0x1200,
		wire.TLV(0x13, 0, []byte{3}), wire.TLV(0x6e, 2, []byte{192, 0, 2, 9}))))
	if sf.Result != 0 || binary.BigEndian.Uint16(sf.Elements()[0x03][2:4]) != 0 {
		t.Fatalf("expected strict search to filter room with moderate participant, got %x", sf.Elements()[0x03])
	}

	// Join with NAT 3 (Strict) and different public IP -> refused with errNATMismatch BEFORE calling JoinRoom!
	jf := reply(t, a.joinRoom(ctx, a.log(), Title{}, st, frame(0x3201,
		wire.TLV(0x3a, 2, roomIDBytes), wire.TLV(0x13, 0, []byte{3}), wire.TLV(0x6e, 2, []byte{192, 0, 2, 9}))))
	if jf.Result != errNATMismatch {
		t.Fatalf("expected errNATMismatch (%#x), got %#x", errNATMismatch, jf.Result)
	}
	if r.joinCalls != 0 {
		t.Fatalf("JoinRoom must not be called for NAT-incompatible join, called %d times", r.joinCalls)
	}

	// Same LAN exception: NAT 3 joiner shares public IP + /24 private subnet with p2 -> ALLOWED in both Search and Join!
	r.membersByID["room-1"][1].Addr = []byte{192, 168, 10, 20}
	r.searchList[0].MemberList[1].Addr = []byte{192, 168, 10, 20}
	a.recordPeerNet("p2", peerNetInfo{nat: 2, pubIP: net.IPv4(198, 51, 100, 2), privIP: net.IPv4(192, 168, 10, 20)})
	stLAN := &conn{
		stop: make(chan struct{}),
		sess: &Session{Account: "me-lan", OnlineID: "LanJoiner", Key: bytes.Repeat([]byte{0x22}, 20)},
		w:    &mockConn{remote: &net.TCPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 50000}},
	}
	sfLAN := reply(t, a.searchRooms(ctx, a.log(), Title{}, stLAN, frame(0x1200,
		wire.TLV(0x13, 0, []byte{3}), wire.TLV(0x6e, 2, []byte{192, 168, 10, 30}))))
	if binary.BigEndian.Uint16(sfLAN.Elements()[0x03][2:4]) != 1 {
		t.Fatalf("expected same-LAN strict search to include room, got %x", sfLAN.Elements()[0x03])
	}
	jfLAN := reply(t, a.joinRoom(ctx, a.log(), Title{}, stLAN, frame(0x3201,
		wire.TLV(0x3a, 2, roomIDBytes), wire.TLV(0x13, 0, []byte{3}), wire.TLV(0x6e, 2, []byte{192, 168, 10, 30}))))
	if jfLAN.Result != 0 || r.joinCalls != 1 {
		t.Fatalf("same-LAN strict join failed: result=%#x joinCalls=%d", jfLAN.Result, r.joinCalls)
	}

	// PublishEndpoint must NOT drop NAT when 0x6e is missing, and validates 1..3.
	stNoAddr := &conn{
		stop: make(chan struct{}),
		sess: &Session{Account: "no-addr", OnlineID: "NoAddr", Key: bytes.Repeat([]byte{0x33}, 20)},
	}
	addr, nat := a.publishEndpoint(ctx, a.log(), "room-1", "no-addr", stNoAddr, frame(0x3200, wire.TLV(0x13, 0, []byte{3})))
	if addr != nil || nat != 3 {
		t.Fatalf("publishEndpoint dropped nat without 0x6e: addr=%v nat=%d", addr, nat)
	}
	if ep := r.publishedEP["no-addr"]; ep.nat != 3 {
		t.Fatalf("SetEndpoints did not receive nat=3: %+v", ep)
	}
	if _, badNat := a.publishEndpoint(ctx, a.log(), "room-1", "bad-nat", stNoAddr, frame(0x3200, wire.TLV(0x13, 0, []byte{9}))); badNat != 0 {
		t.Fatalf("invalid NAT 9 should normalize to 0, got %d", badNat)
	}
}

func TestJoinNoFallbackNewestAndErrorRepliesAndRollback(t *testing.T) {
	ctx := context.Background()
	roomID := uint64(1)<<48 | 0x111111110000
	roomIDBytes := binary.BigEndian.AppendUint64(nil, roomID)

	r := &hardeningRooms{
		searchList: []RoomInfo{{ID: "room-1", RoomID: roomID, Owner: "host", Network: "np", Max: 8, Members: 1}},
	}
	stStore, ks := newMemKeyStore()
	a, st := newHardeningAgent(r, stStore)

	// Room ID miss must NOT fall back to rooms[0]; must return proper error reply (not nil).
	miss := reply(t, a.joinRoom(ctx, a.log(), Title{}, st, frame(0x3201, wire.TLV(0x3a, 2, []byte{0, 1, 0xde, 0xad, 0xbe, 0xef, 0, 0}))))
	if miss.Result != errNoSuchRoom || r.joinCalls != 0 {
		t.Fatalf("room miss must return errNoSuchRoom without joining: result=%#x joins=%d", miss.Result, r.joinCalls)
	}

	// JoinRoom failure must return a proper error reply (not nil).
	r.joinErr = status.Error(codes.ResourceExhausted, "full")
	full := reply(t, a.joinRoom(ctx, a.log(), Title{}, st, frame(0x3201, wire.TLV(0x3a, 2, roomIDBytes))))
	if full.Result != errRoomFull {
		t.Fatalf("expected errRoomFull on ResourceExhausted, got %#x", full.Result)
	}
	r.joinErr = nil

	// newRoomKey failure in joinRoom rolls back via LeaveRoom and returns error reply.
	ks.putErr = errors.New("db down")
	jf := reply(t, a.joinRoom(ctx, a.log(), Title{}, st, frame(0x3201, wire.TLV(0x3a, 2, roomIDBytes))))
	if jf.Result != errInternal || len(r.leaveCalls) != 1 || r.leaveCalls[0] != "room-1:me" || st.carries("room-1") {
		t.Fatalf("joinRoom key failure rollback: result=%#x leaves=%v pushRoom=%q", jf.Result, r.leaveCalls, st.pushRoom)
	}

	// newRoomKey failure in createRoom rolls back via LeaveRoom and returns error reply.
	r.leaveCalls = nil
	cf := reply(t, a.createRoom(ctx, a.log(), Title{}, st, frame(0x3200, wire.TLV(0x3f, 4, []byte{0, 8}))))
	if cf.Result != errInternal || len(r.leaveCalls) != 1 || st.carries("11111111-0000-0000-0000-000000000000") {
		t.Fatalf("createRoom key failure rollback: result=%#x leaves=%v pushRoom=%q", cf.Result, r.leaveCalls, st.pushRoom)
	}
}

func TestKeyRevocationMembershipChecksAndPushRoomTargeting(t *testing.T) {
	ctx := context.Background()
	stStore, ks := newMemKeyStore()
	r := &hardeningRooms{
		room: JoinedRoom{
			ID:  "room-1",
			Max: 8,
			Members: []RoomMember{
				{No: 1, Account: "host", Owner: true, Bin: []byte{1, 2, 3, 4}},
				{No: 2, Account: "peer", Bin: []byte{5, 6, 7, 8}},
			},
		},
		membersByID: map[string][]RoomMember{
			"room-1": {
				{No: 1, Account: "host", Owner: true},
				{No: 2, Account: "peer"},
			},
		},
	}
	a, st := newHardeningAgent(r, stStore)
	st.room = "room-1"
	st.setPushRoom("room-1", bytes.Repeat([]byte{0xaa}, 16))
	_ = stStore.PutRoomKey(ctx, "room-1", "me", bytes.Repeat([]byte{0xaa}, 16))
	_ = stStore.PutRoomKey(ctx, "room-1", "host", bytes.Repeat([]byte{0xbb}, 16))
	_ = stStore.PutRoomKey(ctx, "room-1", "peer", bytes.Repeat([]byte{0xcc}, 16))

	// Non-member ("me" is not in room-1) rejected from roomMessage and getMemberData!
	rm := reply(t, a.roomMessage(ctx, a.log(), st, frame(wire.CmdSendRoomMessage, wire.TLV(0x1b, 2, []byte("spam"))), st.sess.Key))
	if rm.Result != errForbidden {
		t.Fatalf("non-member roomMessage must return errForbidden, got %#x", rm.Result)
	}
	gm := reply(t, a.getMemberData(ctx, a.log(), st, frame(0x3207, wire.TLV(0x16, 4, []byte{0, 0x10})), st.sess.Key))
	if gm.Result != errForbidden {
		t.Fatalf("non-member getMemberData must return errForbidden, got %#x", gm.Result)
	}

	// Targeted pushRoom delivery: peer has a room conn carrying "room-1" AND a newer main conn registered after it.
	// Room message from host must land on peer's room conn, NOT the newer main conn!
	peerRoomW, peerMainW := &mockConn{}, &mockConn{}
	peerRoomConn := &conn{stop: make(chan struct{}), sess: &Session{Account: "peer"}, w: peerRoomW}
	peerRoomConn.setPushRoom("room-1", bytes.Repeat([]byte{0xcc}, 16))
	peerMainConn := &conn{stop: make(chan struct{}), sess: &Session{Account: "peer"}, w: peerMainW}
	a.registerConn(peerRoomConn)
	a.registerConn(peerMainConn) // would have overwritten msgConns["peer"] before the fix!

	hostConn := &conn{stop: make(chan struct{}), sess: &Session{Account: "host", Key: bytes.Repeat([]byte{0xdd}, 20)}, room: "room-1"}
	okReply := reply(t, a.roomMessage(ctx, a.log(), hostConn, frame(wire.CmdSendRoomMessage, wire.TLV(0x1b, 2, []byte("hi"))), hostConn.sess.Key))
	if okReply.Result != 0 {
		t.Fatalf("member roomMessage failed: %#x", okReply.Result)
	}
	if peerRoomW.buf.Len() == 0 || peerMainW.buf.Len() != 0 {
		t.Fatalf("message targeted wrong conn: room=%d bytes, main=%d bytes", peerRoomW.buf.Len(), peerMainW.buf.Len())
	}

	// Kickout revokes peer's key in m2_room_keys.
	kf := reply(t, a.kickout(ctx, a.log(), hostConn, frame(0x3211, wire.TLV(0x16, 4, []byte{0, 0x20})), hostConn.sess.Key))
	if kf.Result != 0 {
		t.Fatalf("kickout failed: %#x", kf.Result)
	}
	if k, _ := stStore.GetRoomKey(ctx, "room-1", "peer"); k != nil {
		t.Fatalf("kicked member room key was not revoked")
	}

	// LeaveRoom (0x3202) revokes caller's key in m2_room_keys and clears st.pushRoom.
	st.room = "room-1"
	st.setPushRoom("room-1", bytes.Repeat([]byte{0xaa}, 16))
	lf := reply(t, a.roomRequest(ctx, a.log(), st, frame(0x3202)))
	if lf.Result != 0 || st.carries("room-1") || len(ks.deleted) < 2 {
		t.Fatalf("leave did not revoke key or clear pushRoom: result=%#x carries=%v deleted=%v", lf.Result, st.carries("room-1"), ks.deleted)
	}
	if k, _ := stStore.GetRoomKey(ctx, "room-1", "me"); k != nil {
		t.Fatalf("left member room key was not revoked")
	}
}

func TestPushEventKickoutAndOwnerMigrationGuard(t *testing.T) {
	ctx := context.Background()
	stStore, _ := newMemKeyStore()
	r := &hardeningRooms{
		membersErr: errors.New("core unreachable"),
	}
	a, _ := newHardeningAgent(r, stStore)

	// 1. Kicked member receives EventMemberLeft (CauseKickout) even after m2_room_keys revocation!
	kickedKey := bytes.Repeat([]byte{0x44}, 16)
	kickedW := &mockConn{}
	kickedConn := &conn{stop: make(chan struct{}), sess: &Session{Account: "me"}, w: kickedW}
	kickedConn.setPushRoom("room-1", kickedKey)
	// Note: key is NOT in stStore (simulating already revoked by kickout).
	a.pushEvent(ctx, kickedConn, "me", "Joiner", RoomEvent{
		Type: "member_left", Session: "room-1", Subject: "me", MemberNo: 2, Text: "kicked",
	})
	ev, _, err := wire.Parse(kickedW.buf.Bytes())
	if err != nil || ev == nil || ev.Cmd != wire.EventMemberLeft || !ev.Verify(kickedKey) {
		t.Fatalf("kicked member did not receive valid EventMemberLeft: err=%v ev=%+v", err, ev)
	}
	if cause := ev.Elements()[0x62]; len(cause) != 1 || cause[0] != wire.CauseKickout {
		t.Fatalf("expected CauseKickout (%d), got %x", wire.CauseKickout, cause)
	}
	if kickedConn.carries("room-1") {
		t.Fatalf("pushRoom should be cleared after kicked EventMemberLeft")
	}

	// Voluntary self-leave is still skipped.
	volW := &mockConn{}
	volConn := &conn{stop: make(chan struct{}), sess: &Session{Account: "me"}, w: volW}
	volConn.setPushRoom("room-1", kickedKey)
	a.pushEvent(ctx, volConn, "me", "Joiner", RoomEvent{
		Type: "member_left", Session: "room-1", Subject: "me", MemberNo: 2, Text: "leave",
	})
	if volW.buf.Len() != 0 {
		t.Fatalf("voluntary self-leave should not push EventMemberLeft")
	}

	// 2. If pushOwner fails (e.g. Members fails), pushLeft must NOT send MemberLeft for the old owner.
	remW := &mockConn{}
	remConn := &conn{stop: make(chan struct{}), sess: &Session{Account: "peer"}, w: remW}
	remConn.setPushRoom("room-1", bytes.Repeat([]byte{0x55}, 16))
	remConn.setOwner(1) // member 1 is known owner
	a.pushEvent(ctx, remConn, "peer", "Peer2", RoomEvent{
		Type: "member_left", Session: "room-1", Subject: "host", MemberNo: 1, Text: "leave",
	})
	if remW.buf.Len() != 0 {
		t.Fatalf("MemberLeft for old owner must not be sent when pushOwner fails, wrote %d bytes", remW.buf.Len())
	}
}

func TestErrorPropagationAcrossRoomCommands(t *testing.T) {
	ctx := context.Background()
	permErr := status.Error(codes.PermissionDenied, "not owner")
	r := &hardeningRooms{
		room:        JoinedRoom{ID: "room-1", Members: []RoomMember{{No: 1, Account: "host", Owner: true}, {No: 2, Account: "me"}}},
		kickErr:     permErr,
		setAttrsErr: permErr,
		setDataErr:  permErr,
		setBinErr:   permErr,
		leaveErr:    status.Error(codes.Internal, "db err"),
	}
	a, st := newHardeningAgent(r, nil)
	a.Titles = map[string]Title{"NPWR05636_00": mcTitle}
	st.comm = "NPWR05636_00"
	st.room = "room-1"
	st.setPushRoom("room-1", bytes.Repeat([]byte{0x11}, 16))

	if f := reply(t, a.kickout(ctx, a.log(), st, frame(0x3211, wire.TLV(0x16, 4, []byte{0, 0x10})), st.sess.Key)); f.Result != errForbidden {
		t.Fatalf("kickout swallowed error: %#x", f.Result)
	}
	if f := reply(t, a.setRoomInternal(ctx, a.log(), st, frame(0x3204, reqInt(0x57, []byte{1, 2})), st.sess.Key)); f.Result != errForbidden {
		t.Fatalf("setRoomInternal swallowed error: %#x", f.Result)
	}
	if f := reply(t, a.setExternal(ctx, a.log(), st, frame(0x1207, wire.TLV(0x55, 2, []byte{1, 2})))); f.Result != errForbidden {
		t.Fatalf("setExternal swallowed error: %#x", f.Result)
	}
	// 0x1202 via handle0: MAC with st.sess.Key
	req1202 := wire.Request(st.sess.Key, 0x1202, [4]byte{}, wire.TLV(0x55, 2, []byte{1, 2}))
	f1202, _, _ := wire.Parse(req1202)
	if f := reply(t, a.handle0(ctx, st, f1202)); f.Result != errForbidden {
		t.Fatalf("0x1202 swallowed SetRoomData error: %#x", f.Result)
	}
	r.setDataErr = nil
	if f := reply(t, a.handle0(ctx, st, f1202)); f.Result != errForbidden {
		t.Fatalf("0x1202 swallowed storeAttrs error: %#x", f.Result)
	}
	if f := reply(t, a.setMemberData(ctx, a.log(), st, frame(0x3206, reqMember([]byte{1, 2, 3, 4})), st.sess.Key)); f.Result != errForbidden {
		t.Fatalf("setMemberData swallowed error: %#x", f.Result)
	}
	if f := reply(t, a.roomRequest(ctx, a.log(), st, frame(0x3202))); f.Result != errInternal {
		t.Fatalf("LeaveRoom swallowed error: %#x", f.Result)
	}
}

func TestHeartbeatOnlyLiveConnsAndDisconnectLeavesRoom(t *testing.T) {
	ctx := context.Background()
	stStore, ks := newMemKeyStore()
	r := &hardeningRooms{}
	a, _ := newHardeningAgent(r, stStore)

	_ = stStore.PutRoomKey(ctx, "room-1", "live", bytes.Repeat([]byte{0x77}, 16))
	liveRoom := &conn{stop: make(chan struct{}), sess: &Session{Account: "live"}, w: &mockConn{}}
	liveRoom.setPushRoom("room-1", bytes.Repeat([]byte{0x77}, 16))
	liveMain := &conn{stop: make(chan struct{}), sess: &Session{Account: "live"}, w: &mockConn{}}
	a.registerConn(liveMain)
	a.registerConn(liveRoom)

	// HeartbeatActive only touches live registered connections (once per account).
	if n := a.HeartbeatActive(ctx); n != 1 || len(r.heartbeats) != 1 || r.heartbeats[0] != "live" {
		t.Fatalf("HeartbeatActive live: n=%d beats=%v", n, r.heartbeats)
	}

	// Closing the main connection (no pushRoom) does NOT leave the room.
	a.unregisterConn(liveMain)
	a.onDisconnect(liveMain)
	if len(r.leaveCalls) != 0 {
		t.Fatalf("closing main conn left room: %v", r.leaveCalls)
	}

	// Closing the room connection stops heartbeating AND leaves the room + revokes key.
	a.unregisterConn(liveRoom)
	a.onDisconnect(liveRoom)
	r.heartbeats = nil
	if n := a.HeartbeatActive(ctx); n != 0 || len(r.heartbeats) != 0 {
		t.Fatalf("disconnected session was still heartbeated: n=%d beats=%v", n, r.heartbeats)
	}
	if len(r.leaveCalls) != 1 || r.leaveCalls[0] != "room-1:live" {
		t.Fatalf("room disconnect did not leave room: %v", r.leaveCalls)
	}
	if len(ks.deleted) != 1 || ks.deleted[0] != "room-1:live" {
		t.Fatalf("room disconnect did not revoke room key: %v", ks.deleted)
	}

	// End-to-end ServePlain TCP drop triggers unregisterConn + onDisconnect cleanly.
	r.leaveCalls = nil
	srv, cli := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.ServePlain(srv)
	}()
	_ = cli.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServePlain did not exit on TCP close")
	}
}
