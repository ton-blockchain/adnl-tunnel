package tunnel

import "testing"

func TestCheckSeqnoWraparoundPreventsReplay(t *testing.T) {
	s := &Section{}

	// Advance near uint32 wraparound, then wrap to 1.
	if !s.checkSeqno(0xFFFFFFFF, false) {
		t.Fatal("expected 0xFFFFFFFF to be accepted")
	}
	if !s.checkSeqno(1, false) {
		t.Fatal("expected wrapped seqno 1 to be accepted")
	}

	// Replaying 0xFFFFFFFF right after wraparound must be rejected (it is behind 1 in modular uint32 space, not ahead).
	if s.checkSeqno(0xFFFFFFFF, false) {
		t.Fatal("expected replayed pre-wrap seqno 0xFFFFFFFF to be rejected")
	}
	// And replaying 1 must still be rejected.
	if s.checkSeqno(1, false) {
		t.Fatal("expected replayed seqno 1 to be rejected")
	}
}
