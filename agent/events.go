package agent

import (
	"context"
	"fmt"

	"openpak/np-matching2/wire"
)

// setPushRoom marks the connection as the room's own connection (conn.pushRoom) and caches its room key
// so a final kickout/destroy event can still be MAC'd after m2_room_keys revocation.
func (st *conn) setPushRoom(id string, key []byte) {
	st.mu.Lock()
	st.pushRoom = id
	if id == "" || len(key) == 0 {
		st.pushRoomKey = nil
	} else {
		st.pushRoomKey = append([]byte(nil), key...)
	}
	st.mu.Unlock()
}

func (st *conn) clearPushRoom() string {
	st.mu.Lock()
	prev := st.pushRoom
	st.pushRoom = ""
	st.pushRoomKey = nil
	st.mu.Unlock()
	return prev
}

func (st *conn) roomPushKey(session string) []byte {
	st.mu.Lock()
	defer st.mu.Unlock()
	if session == "" || st.pushRoom != session || len(st.pushRoomKey) == 0 {
		return nil
	}
	return append([]byte(nil), st.pushRoomKey...)
}

func (st *conn) setOwner(no uint32) {
	st.mu.Lock()
	st.owner = no
	st.mu.Unlock()
}

func (st *conn) ownerNo() uint32 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.owner
}

// pushOwner sends OwnerChanged (0x3212) when the room's owner in the core is not the one this console knows. It runs on the core's
// owner_changed and, before the MemberLeft, when the leaver is the owner this console knows (the core announces the leave first, the
// console needs the owner moved first: wire.OwnerChanged). leaver is that member's number (0 = none).
// Returns true if the owner is moved (or already moved away from leaver), false on failure.
func (a *Agent) pushOwner(ctx context.Context, st *conn, account, session string, leaver uint32) bool {
	log := a.log().With("session", session, "account", account)
	key := a.pushRoomKey(ctx, st, session, account)
	if key == nil {
		return false
	}
	members, err := a.Rooms.Members(ctx, session, account)
	if err != nil {
		log.Warn("matching2 event members", "err", err)
		return false
	}
	owner := ownerOf(members, leaver)
	if owner == nil {
		return false
	}
	if owner.No == st.ownerNo() {
		return leaver == 0 || owner.No != leaver
	}
	pkt := wire.OwnerChanged(key, roomIDOf(session), wire.MemberID(owner.No), wire.NpID(a.onlineID(ctx, owner.Account), a.country(ctx, owner.Account)), wire.CauseLeave)
	if err := st.write(pkt); err != nil {
		log.Warn("matching2 event write", "err", err)
		return false
	}
	st.setOwner(owner.No)
	a.Capture.Event(st.id, account, wire.EventOwnerChanged, "", pkt)
	log.Info("matching2 event sent", "code", fmt.Sprintf("0x%04x", wire.EventOwnerChanged), "owner", owner.No, "conn", st.id)
	return true
}

func (a *Agent) pushRoomKey(ctx context.Context, st *conn, session, account string) []byte {
	if a.Store != nil {
		if k, err := a.Store.GetRoomKey(ctx, session, account); err == nil && len(k) > 0 {
			return k
		}
	}
	return st.roomPushKey(session)
}

// ownerOf is the room's owner without the leaver, by markOwner's rule: the flagged owner, else the lowest member number.
func ownerOf(members []RoomMember, leaver uint32) *RoomMember {
	var owner *RoomMember
	for i, m := range members {
		if m.No != leaver && (owner == nil || m.Owner && !owner.Owner || m.Owner == owner.Owner && m.No < owner.No) {
			owner = &members[i]
		}
	}
	return owner
}

// carries tells whether room events of session go out on this connection.
func (st *conn) carries(session string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return session != "" && session == st.pushRoom
}

// causeOf maps the core's leave reason to the 0x62 event cause.
func causeOf(reason string) byte {
	switch reason {
	case "leave", "":
		return wire.CauseLeave
	case "kicked":
		return wire.CauseKickout
	}
	return wire.CauseMemberDisappeared // ponytail: ttl reaps and anything else; finer causes when a game cares
}

// pushLeft sends MemberLeft (0x320f) for a member's leave (including involuntary kickout/reap of self), or RoomDestroyed (0x3213)
// when the room ended. The leaver's member number and account come with the core event (it is no longer in the member list).
func (a *Agent) pushLeft(ctx context.Context, st *conn, account string, ev RoomEvent) {
	log := a.log().With("session", ev.Session, "account", account)
	key := a.pushRoomKey(ctx, st, ev.Session, account)
	if key == nil {
		log.Info("matching2 event skipped: no room key for this member", "event", ev.Type)
		return
	}
	cause := causeOf(ev.Text)
	var pkt []byte
	code := uint16(wire.EventRoomDestroyed)
	if ev.Type == "session_ended" {
		pkt = wire.RoomDestroyed(key, cause)
	} else {
		if ev.MemberNo == 0 {
			return
		}
		if ev.Subject != account && ev.MemberNo == st.ownerNo() {
			if !a.pushOwner(ctx, st, account, ev.Session, ev.MemberNo) {
				log.Warn("matching2 member_left skipped: owner migration push failed", "member", ev.MemberNo)
				return
			}
		}
		code = wire.EventMemberLeft
		pkt = wire.MemberLeft(key, roomIDOf(ev.Session), wire.MemberID(ev.MemberNo), wire.NpID(a.onlineID(ctx, ev.Subject), a.country(ctx, ev.Subject)), cause)
	}
	if err := st.write(pkt); err != nil {
		log.Warn("matching2 event write", "err", err)
		return
	}
	if ev.Subject == account || ev.Type == "session_ended" {
		st.setPushRoom("", nil)
	}
	a.Capture.Event(st.id, account, code, "", pkt)
	log.Info("matching2 event sent", "code", fmt.Sprintf("0x%04x", code), "member", ev.MemberNo, "cause", cause, "conn", st.id)
}
