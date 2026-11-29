package session

import (
	"slices"
	"testing"

	"github.com/xLTJ/unobservable_chat/chat"
)

// These tests drive the two presence functions the receive loop calls:
//
//	notePresence(members, sender, name, cellCount) string   "here", "joined" or "" for nothing to report
//	sweepPresence(members, cellCount) []string              the names that left; their entries are deleted
//
// cellCount is the number of cells received since this client got the room key, counting the
// current one. An id first seen at a count up to chat.HereWithinCells is "here", a later one
// "joined". A member is gone once chat.LeaveAfterCells cells have passed since its last cell.

// senderID makes a sender id that is easy to tell apart in failure messages.
func senderID(n byte) [4]byte {
	return [4]byte{n, n, n, n}
}

func checkKind(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: notePresence returned %q, want %q", what, got, want)
	}
}

func checkLeft(t *testing.T, what string, got, want []string) {
	t.Helper()
	gotSorted := slices.Sorted(slices.Values(got)) // map order is random, so compare as sets
	wantSorted := slices.Sorted(slices.Values(want))
	if !slices.Equal(gotSorted, wantSorted) {
		t.Errorf("%s: sweepPresence returned %q, want %q", what, got, want)
	}
}

func TestPresenceHereWithinWindow(t *testing.T) {
	members := make(map[[4]byte]*member)

	// everyone already in the room sends every tick, so they all show within the window
	checkKind(t, "first cell after the key", notePresence(members, senderID(1), "alice", 1), "here")
	checkKind(t, "last cell of the window", notePresence(members, senderID(2), "bob", chat.HereWithinCells), "here")
}

func TestPresenceJoinedAfterWindow(t *testing.T) {
	members := make(map[[4]byte]*member)

	checkKind(t, "first cell after the window",
		notePresence(members, senderID(1), "alice", chat.HereWithinCells+1), "joined")
}

func TestPresenceReportedOnce(t *testing.T) {
	members := make(map[[4]byte]*member)

	checkKind(t, "first cell", notePresence(members, senderID(1), "alice", 1), "here")

	// every later cell from the same id is silent, named or not, and a changed name is not news
	laterCells := []struct {
		cellCount int
		name      string
	}{{9, "alice"}, {17, ""}, {40, "alice"}, {41, "mallory"}}
	for _, cell := range laterCells {
		checkKind(t, "a later cell", notePresence(members, senderID(1), cell.name, cell.cellCount), "")
	}
}

func TestPresenceWaitsForName(t *testing.T) {
	members := make(map[[4]byte]*member)

	// an id is counted from its first cell but reported only once its name is known,
	// e.g. when its first cells are fragments of a message that completes later
	checkKind(t, "nameless first cell", notePresence(members, senderID(1), "", 3), "")
	checkKind(t, "nameless second cell", notePresence(members, senderID(1), "", 11), "")

	// named long after the window: still "here", since the id was first seen inside it
	checkKind(t, "named late, first seen in the window",
		notePresence(members, senderID(1), "alice", 60), "here")

	// and the other way round: first seen after the window, named later, is "joined"
	checkKind(t, "nameless first cell after the window",
		notePresence(members, senderID(2), "", chat.HereWithinCells+1), "")
	checkKind(t, "named later, first seen after the window",
		notePresence(members, senderID(2), "bob", chat.HereWithinCells+30), "joined")
}

func TestPresenceLeave(t *testing.T) {
	members := make(map[[4]byte]*member)
	notePresence(members, senderID(1), "alice", 100)

	checkLeft(t, "one cell short of the limit", sweepPresence(members, 100+chat.LeaveAfterCells-1), nil)
	if _, ok := members[senderID(1)]; !ok {
		t.Fatal("alice was removed before the limit")
	}

	checkLeft(t, "at the limit", sweepPresence(members, 100+chat.LeaveAfterCells), []string{"alice"})
	if _, ok := members[senderID(1)]; ok {
		t.Error("alice is still in the map after leaving")
	}

	// reported once: the next sweep has nothing more to say
	checkLeft(t, "the sweep after", sweepPresence(members, 100+chat.LeaveAfterCells+1), nil)
}

func TestPresenceEveryCellCountsAsSeen(t *testing.T) {
	members := make(map[[4]byte]*member)
	notePresence(members, senderID(1), "alice", 1)

	// a nameless cell (a fragment of a message) proves the member is still there
	notePresence(members, senderID(1), "", 50)
	checkLeft(t, "after a nameless cell", sweepPresence(members, 1+chat.LeaveAfterCells), nil)

	// and so does a named one
	notePresence(members, senderID(1), "alice", 120)
	checkLeft(t, "after a named cell", sweepPresence(members, 50+chat.LeaveAfterCells), nil)

	checkLeft(t, "after the last cell", sweepPresence(members, 120+chat.LeaveAfterCells), []string{"alice"})
}

func TestPresenceUnnamedLeavesSilently(t *testing.T) {
	members := make(map[[4]byte]*member)

	// never reported as here, so never reported as left, but the entry still goes
	notePresence(members, senderID(1), "", 5)
	checkLeft(t, "a member never named", sweepPresence(members, 5+chat.LeaveAfterCells), nil)
	if len(members) != 0 {
		t.Errorf("the map holds %d entries after the sweep, want 0", len(members))
	}
}

func TestPresenceRejoin(t *testing.T) {
	members := make(map[[4]byte]*member)
	checkKind(t, "first time", notePresence(members, senderID(1), "alice", 1), "here")
	checkLeft(t, "gone", sweepPresence(members, 1+chat.LeaveAfterCells), []string{"alice"})

	// the same id back after a stall of its own uplink is a new arrival, and reported again
	checkKind(t, "back again", notePresence(members, senderID(1), "alice", 1+chat.LeaveAfterCells+8), "joined")
}

func TestPresenceSameNameTwoIDs(t *testing.T) {
	members := make(map[[4]byte]*member)

	// names prove nothing and aren't unique: two ids with one name are two members
	checkKind(t, "first alice", notePresence(members, senderID(1), "alice", 1), "here")
	checkKind(t, "second alice", notePresence(members, senderID(2), "alice", 2), "here")
	checkLeft(t, "both gone", sweepPresence(members, 2+chat.LeaveAfterCells), []string{"alice", "alice"})
}

func TestPresenceSweepOnlyTheSilent(t *testing.T) {
	members := make(map[[4]byte]*member)
	notePresence(members, senderID(1), "alice", 10)
	notePresence(members, senderID(2), "bob", 50)
	notePresence(members, senderID(3), "carol", 90)

	checkLeft(t, "empty room", sweepPresence(make(map[[4]byte]*member), 1000), nil)
	checkLeft(t, "alice's limit", sweepPresence(members, 10+chat.LeaveAfterCells), []string{"alice"})
	checkLeft(t, "bob's limit", sweepPresence(members, 50+chat.LeaveAfterCells), []string{"bob"})
	if _, ok := members[senderID(3)]; !ok {
		t.Error("carol was removed before her limit")
	}

	// a sweep that comes late reports everyone past the limit at once
	notePresence(members, senderID(4), "dave", 95)
	checkLeft(t, "late sweep", sweepPresence(members, 95+chat.LeaveAfterCells+40), []string{"carol", "dave"})
}
