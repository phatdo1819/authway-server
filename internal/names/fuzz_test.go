package names

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// seedMessages adds a query of the Authway app (with RoutesOption) and a reply with an alias, both versions and the
// option, as a start for the fuzzer
func seedMessages(f *testing.F) {
	name := dnsmessage.MustNewName("files.corp.lan.")
	alias := dnsmessage.MustNewName("alias.corp.lan.")
	opt := func(data []byte) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232},
			Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: RoutesOption, Data: data}}},
		}
	}
	query := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{opt(nil)},
	}
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, Response: true, RecursionAvailable: true},
		Questions: query.Questions,
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 30},
				Body: &dnsmessage.CNAMEResource{CNAME: alias}},
			{Header: dnsmessage.ResourceHeader{Name: alias, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}}},
			{Header: dnsmessage.ResourceHeader{Name: alias, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 15: 1}}},
		},
		Additionals: []dnsmessage.Resource{opt([]byte{4, 1, 2, 3, 4, 0, 0, 0, 60})},
	}
	for _, message := range []dnsmessage.Message{query, reply} {
		data, err := message.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
}

// hasRoutesOption tells whether a message carries RoutesOption
func hasRoutesOption(message *dnsmessage.Message) bool {
	for _, record := range message.Additionals {
		if opt, ok := record.Body.(*dnsmessage.OPTResource); ok {
			for _, option := range opt.Options {
				if option.Code == RoutesOption {
					return true
				}
			}
		}
	}
	return false
}

// The DNS messages of the DNS servers and of the devices are read without trusting them: whatever they hold, nothing
// stops the server, and what it writes back reads back, with the addresses changed as asked and the option of the
// routes only where it puts one.
func FuzzMessages(f *testing.F) {
	seedMessages(f)
	internal, internet := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("2001:db8::1")
	change := map[netip.Addr]netip.Addr{internal: netip.MustParseAddr("198.18.0.5"), internet: {}}
	route := Address{Addr: netip.MustParseAddr("1.2.3.4"), TTL: 10 * time.Second}
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, addresses, ok := Answer(data); ok {
			for _, address := range addresses {
				if !address.Addr.IsValid() || address.TTL < 0 {
					t.Fatalf("an address of the answer: %+v", address)
				}
			}
		}

		if out, ok := Rewrite(data, change, []Address{route}); ok {
			var message dnsmessage.Message
			if err := message.Unpack(out); err != nil {
				t.Fatalf("a rewritten reply that doesn't read: %v", err)
			}
			for _, section := range [][]dnsmessage.Resource{message.Answers, message.Authorities, message.Additionals} {
				for _, record := range section {
					switch body := record.Body.(type) {
					case *dnsmessage.AResource:
						if netip.AddrFrom4(body.A) == internal {
							t.Fatal("an address to change is still there")
						}
					case *dnsmessage.AAAAResource:
						if netip.AddrFrom16(body.AAAA) == internet {
							t.Fatal("an address to take out is still there")
						}
					case *dnsmessage.HTTPSResource, *dnsmessage.SVCBResource:
						t.Fatal("an HTTPS or SVCB record is still there")
					}
				}
			}
			if routes := Routes(out); len(routes) != 1 || routes[0].Addr != route.Addr || routes[0].TTL != route.TTL {
				t.Fatalf("the routes of the reply: %+v", routes)
			}
		}

		if out, ok := TakeRoutes(data); ok && !bytes.Equal(out, data) {
			var message dnsmessage.Message
			if err := message.Unpack(out); err != nil || hasRoutesOption(&message) {
				t.Fatalf("a query without the option: %v", err)
			}
		}
		if out := WithoutRoutes(data); !bytes.Equal(out, data) {
			var message dnsmessage.Message
			if err := message.Unpack(out); err != nil || hasRoutesOption(&message) {
				t.Fatalf("a reply without the option: %v", err)
			}
		}

		if out := Refused(data); out != nil {
			var message dnsmessage.Message
			if err := message.Unpack(out); err != nil || !message.Header.Response ||
				message.Header.RCode != dnsmessage.RCodeServerFailure || out[0] != data[0] || out[1] != data[1] {
				t.Fatalf("a refusal: %+v %v", message.Header, err)
			}
		}
		Routes(data)
	})
}
