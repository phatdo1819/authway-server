package portal

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The DNS answers of the peers not logged in: any query, from any peer, gets no answer or a reply with the ID of the
// query, and a query that reads gets a reply that reads, with the address of the server only. The reply repeats the
// question as it came: DNS allows any byte in a name, a dot too, which this parser refuses, so only the queries it
// reads are read back.
func FuzzDNSAnswer(f *testing.F) {
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'f', 'o', 'o', 0, 0, 1, 0, 1})
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 3, 'f', 'o', 'o', 3, 'l', 'a', 'n', 0, 0, 28, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0})
	f.Add([]byte("00\x010\x00\x01000000\x03.00\x000000"))
	server, server6 := netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("fd00::1")
	f.Fuzz(func(t *testing.T, query []byte) {
		var asked dnsmessage.Parser
		_, err := asked.Start(query)
		if err == nil {
			_, err = asked.AllQuestions()
		}
		readable := err == nil
		for _, address6 := range []netip.Addr{server6, {}} {
			reply := DNSAnswer(query, server, address6)
			if reply == nil {
				continue
			}
			var parser dnsmessage.Parser
			header, err := parser.Start(reply)
			if err != nil || !header.Response || reply[0] != query[0] || reply[1] != query[1] {
				t.Fatalf("the header of the reply: %+v %v", header, err)
			}
			if !readable {
				continue
			}
			if questions, err := parser.AllQuestions(); err != nil || len(questions) != 1 {
				t.Fatalf("the question of the reply: %v %v", questions, err)
			}
			answers, err := parser.AllAnswers()
			if err != nil || len(answers) > 1 {
				t.Fatalf("the answers: %v %v", answers, err)
			}
			for _, answer := range answers {
				switch body := answer.Body.(type) {
				case *dnsmessage.AResource:
					if netip.AddrFrom4(body.A) != server {
						t.Fatalf("an answer that isn't the server: %v", body.A)
					}
				case *dnsmessage.AAAAResource:
					if netip.AddrFrom16(body.AAAA) != address6 {
						t.Fatalf("an answer that isn't the server: %v", body.AAAA)
					}
				default:
					t.Fatalf("an answer of another type: %T", body)
				}
			}
		}
	})
}
