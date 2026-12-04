package facade

import "testing"

func TestUserTargetFromInput(t *testing.T) {
	full := "3c1668b9-d7b7-4e3e-ada0-e374f7b19051"
	cases := []struct {
		in, prefix, wantID, wantFrag string
	}{
		{full, "tri-", full, "u" + hash8(full)},
		{"u87a4e7d6", "tri-", "", "u87a4e7d6"},
		{"tri-u87a4e7d6", "tri-", "", "u87a4e7d6"},
		{"  Tri-U87A4E7D6 ", "tri-", "", "u87a4e7d6"},
	}
	for _, c := range cases {
		id, frag := userTargetFromInput(c.in, c.prefix)
		if id != c.wantID || frag != c.wantFrag {
			t.Errorf("userTargetFromInput(%q) = (%q,%q), want (%q,%q)", c.in, id, frag, c.wantID, c.wantFrag)
		}
	}
}

func TestActorOwnedByUser(t *testing.T) {
	const name = "tri-u87a4e7d6-adhoc"
	other := "tri-u947f1875-adhoc"

	// authoritative owner-map match wins regardless of the fragment
	if !actorOwnedByUser(name, "u-real", "tri-", "u-real", "u00000000") {
		t.Fatal("owner-map full-id match must win")
	}
	if actorOwnedByUser(name, "someone-else", "tri-", "target-user", "u87a4e7d6") {
		t.Fatal("owner-map disagreement must reject even on a fragment match")
	}
	// ownerless (pre-restart) actors fall back to the name fragment
	if !actorOwnedByUser(name, "", "tri-", "", "u87a4e7d6") {
		t.Fatal("ownerless actor must match on the name fragment")
	}
	if actorOwnedByUser(other, "", "tri-", "", "u87a4e7d6") {
		t.Fatal("another user's fragment must not match")
	}
}

func TestUserFragFromName(t *testing.T) {
	if got := userFragFromName("tri-", "tri-u87a4e7d6-adhoc"); got != "u87a4e7d6" {
		t.Fatalf("frag from name: %q", got)
	}
	if got := userFragFromName("tri-", "tri-uNOThex!-x"); got != "" {
		t.Fatalf("non-hex fragment must be empty: %q", got)
	}
	if got := userFragFromName("tri-", "some-actor"); got != "" {
		t.Fatalf("unmanaged shape must be empty: %q", got)
	}
}
