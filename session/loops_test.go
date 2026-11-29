package session

import (
	"bytes"
	"log"
	"slices"
	"strings"
	"testing"

	"github.com/xLTJ/unobservable_chat/chat"
)

// fragment builds a message plaintext as the receive loop gets it from OpenData.
func fragment(sender byte, msg uint16, index byte, last bool, payload string) chat.Plaintext {
	return chat.Plaintext{
		Flag:          chat.FlagMessage,
		Payload:       []byte(payload),
		Sender:        [4]byte{sender, sender, sender, sender},
		MsgNum:        msg,
		FragmentIndex: index,
		Last:          last,
	}
}

// feed runs the fragments through reassembly in order and returns the bodies it delivered.
func feed(messages map[[4]byte]*inProgress, fragments ...chat.Plaintext) []string {
	var delivered []string
	for _, f := range fragments {
		if body := reassembleMessage(messages, f); body != nil {
			delivered = append(delivered, string(body))
		}
	}
	return delivered
}

// captureLog sends the log package's output to a buffer for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &buf
}

func checkDelivered(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("delivered %q, want %q", got, want)
	}
}

func TestReassembleOneCell(t *testing.T) {
	messages := make(map[[4]byte]*inProgress)
	got := feed(messages, fragment(1, 0, 0, true, "hello"))
	checkDelivered(t, got, []string{"hello"})
}

func TestReassembleFragments(t *testing.T) {
	messages := make(map[[4]byte]*inProgress)

	// nothing comes out before the last fragment
	got := feed(messages,
		fragment(1, 0, 0, false, "aa"),
		fragment(1, 0, 1, false, "bb"),
		fragment(1, 0, 2, false, "cc"),
		fragment(1, 0, 3, false, "dd"),
	)
	checkDelivered(t, got, nil)

	// then the whole message, in order
	got = feed(messages, fragment(1, 0, 4, true, "e"))
	checkDelivered(t, got, []string{"aabbccdde"})
}

func TestReassembleLostMiddle(t *testing.T) {
	// a gap drops the whole message, never part of it, and the next message still arrives
	logs := captureLog(t)
	messages := make(map[[4]byte]*inProgress)
	got := feed(messages,
		fragment(1, 0, 0, false, "aa"),
		fragment(1, 0, 1, false, "bb"),
		// fragment 2 lost
		fragment(1, 0, 3, false, "dd"),
		fragment(1, 0, 4, true, "e"),
		fragment(1, 1, 0, true, "next"),
	)
	checkDelivered(t, got, []string{"next"})
	if logs.Len() == 0 {
		t.Error("the dropped message was not logged")
	}
}

func TestReassembleLostTail(t *testing.T) {
	// frag 0 while a message is in progress: the old one is dropped and the new one starts.
	// a one-cell message right after a lost tail must still come out
	logs := captureLog(t)
	messages := make(map[[4]byte]*inProgress)
	got := feed(messages,
		fragment(1, 0, 0, false, "aa"),
		fragment(1, 0, 1, false, "bb"),
		// fragment 2, the last, lost
		fragment(1, 1, 0, true, "next"),
	)
	checkDelivered(t, got, []string{"next"})
	if logs.Len() == 0 {
		t.Error("the dropped message was not logged")
	}

	// and the same for a message of several fragments
	got = feed(messages,
		fragment(1, 2, 0, false, "aa"),
		// fragment 1, the last, lost
		fragment(1, 3, 0, false, "x"),
		fragment(1, 3, 1, true, "y"),
	)
	checkDelivered(t, got, []string{"xy"})
}

func TestReassembleWrongMsgNum(t *testing.T) {
	logs := captureLog(t)
	messages := make(map[[4]byte]*inProgress)

	// the right next index, but from another message: a loss that spans two messages
	got := feed(messages,
		fragment(1, 0, 0, false, "aa"),
		fragment(1, 5, 1, true, "bb"),
	)
	checkDelivered(t, got, nil)
	if logs.Len() == 0 {
		t.Error("the dropped message was not logged")
	}
}

func TestReassembleNoStart(t *testing.T) {
	logs := captureLog(t)
	messages := make(map[[4]byte]*inProgress)

	// a fragment after the first with nothing in progress, also right after a completed message
	got := feed(messages,
		fragment(1, 0, 1, true, "orphan"),
		fragment(1, 1, 0, true, "a"),
		fragment(1, 2, 1, true, "b"),
	)
	checkDelivered(t, got, []string{"a"})
	if logs.Len() == 0 {
		t.Error("the dropped fragments were not logged")
	}
}

func TestReassembleInterleaved(t *testing.T) {
	// several members send fragments in the same ticks; each sender is put together on its own
	messages := make(map[[4]byte]*inProgress)
	got := feed(messages,
		fragment(1, 0, 0, false, "a1"),
		fragment(2, 0, 0, false, "b1"),
		fragment(1, 0, 1, false, "a2"),
		fragment(2, 0, 1, true, "b2"),
		fragment(1, 0, 2, true, "a3"),
	)
	checkDelivered(t, got, []string{"b1b2", "a1a2a3"})
}

func TestReassembleFragmentLimit(t *testing.T) {
	// at most FragmentsMax (10) fragments
	messages := make(map[[4]byte]*inProgress)

	var ten []chat.Plaintext
	for i := range 10 {
		ten = append(ten, fragment(1, 0, byte(i), i == 9, "x"))
	}
	checkDelivered(t, feed(messages, ten...), []string{strings.Repeat("x", 10)})

	logs := captureLog(t)
	var eleven []chat.Plaintext
	for i := range 11 {
		eleven = append(eleven, fragment(1, 1, byte(i), i == 10, "x"))
	}
	checkDelivered(t, feed(messages, eleven...), nil)
	if logs.Len() == 0 {
		t.Error("the 11-fragment message was not logged")
	}
}

func TestReassembleSizeLimit(t *testing.T) {
	// a body grows to at most 4129 bytes: 1 + DisplayNameMaxLen + MessageMaxLen
	maxBody := 1 + chat.DisplayNameMaxLen + chat.MessageMaxLen
	full := strings.Repeat("x", chat.PayloadMaxSize)
	messages := make(map[[4]byte]*inProgress)

	// exactly the largest body: 9 full fragments and a shorter last one
	var largest []chat.Plaintext
	for i := range 9 {
		largest = append(largest, fragment(1, 0, byte(i), false, full))
	}
	largest = append(largest, fragment(1, 0, 9, true, strings.Repeat("x", maxBody-9*chat.PayloadMaxSize)))
	got := feed(messages, largest...)
	if len(got) != 1 || len(got[0]) != maxBody {
		t.Errorf("the largest body: delivered %d messages, want 1 of %d bytes", len(got), maxBody)
	}

	// 10 full fragments are within the fragment limit but over the size limit
	logs := captureLog(t)
	var tooBig []chat.Plaintext
	for i := range 10 {
		tooBig = append(tooBig, fragment(1, 1, byte(i), i == 9, full))
	}
	if got := feed(messages, tooBig...); len(got) != 0 {
		t.Errorf("a %d-byte body was delivered, want it dropped", 10*chat.PayloadMaxSize)
	}
	if logs.Len() == 0 {
		t.Error("the oversized message was not logged")
	}
}

func TestReassembleClearsState(t *testing.T) {
	// nothing in progress means no entry, so a sender that leaves leaves nothing behind
	_ = captureLog(t)
	messages := make(map[[4]byte]*inProgress)

	feed(messages, fragment(1, 0, 0, true, "done"))
	if len(messages) != 0 {
		t.Errorf("after a completed message: %d entries, want 0", len(messages))
	}

	feed(messages, fragment(1, 1, 0, false, "aa"), fragment(1, 1, 2, true, "cc"))
	if len(messages) != 0 {
		t.Errorf("after a dropped message: %d entries, want 0", len(messages))
	}
}

// The tests from here on drive the two presence functions the receive loop calls:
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
