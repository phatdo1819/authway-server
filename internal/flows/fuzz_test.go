package flows

import "testing"

// The lines of conntrack are read without trusting them: anything else than an event with both directions is left
// out, and an event read has addresses.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`<flow type="new"><meta direction="original"><layer3 protonum="2" protoname="ipv4"><src>10.8.0.2</src><dst>1.1.1.1</dst></layer3>` +
		`<layer4 protonum="6" protoname="tcp"><sport>40000</sport><dport>443</dport></layer4></meta><meta direction="reply"><layer3 protonum="2" protoname="ipv4">` +
		`<src>1.1.1.1</src><dst>10.8.0.2</dst></layer3></meta><meta direction="independent"><id>5</id></meta></flow>`))
	f.Add([]byte(`<?xml version="1.0" encoding="utf-8"?>`))
	f.Fuzz(func(t *testing.T, line []byte) {
		if event, ok := Parse(line); ok && (!event.Source.IsValid() || !event.Destination.IsValid() || !event.ReplySource.IsValid()) {
			t.Fatalf("an event without its addresses: %+v", event)
		}
	})
}
