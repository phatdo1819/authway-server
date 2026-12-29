package admin

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The history lists as CSV, for a spreadsheet: every row that matches the filter, the times in UTC (ISO 8601), the
// bytes as numbers, the reasons and the kinds as codes.

func (a *Admin) historyCSV(w http.ResponseWriter, r *http.Request, who *identity) {
	page, err := a.core.HistoryPage(filter(r, true))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	rows := [][]string{{"server", "peer", "user", "address", "public_ip", "started", "ended", "end_reason"}}
	for _, s := range page.Items {
		rows = append(rows, []string{s.ServerName, s.PeerName, s.Username, s.Address, s.Endpoint, isoTime(s.StartedAt),
			isoTime(s.EndedAt), s.EndReason})
	}
	writeCSV(w, "authway-logins", rows, page.Total)
}

func (a *Admin) connectionsCSV(w http.ResponseWriter, r *http.Request, who *identity) {
	page, err := a.core.ConnectionsPage(filter(r, true))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	rows := [][]string{{"server", "peer", "user", "address", "public_ip", "started", "last_seen", "ended", "received_bytes", "sent_bytes"}}
	for _, c := range page.Items {
		rows = append(rows, []string{c.ServerName, c.PeerName, c.Username, c.Address, c.Endpoint, isoTime(c.StartedAt),
			isoTime(c.LastSeen), isoTime(c.EndedAt), strconv.FormatInt(c.Received, 10), strconv.FormatInt(c.Sent, 10)})
	}
	writeCSV(w, "authway-connections", rows, page.Total)
}

func (a *Admin) flowsCSV(w http.ResponseWriter, r *http.Request, who *identity) {
	page, err := a.core.FlowsPage(filter(r, true))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	rows := [][]string{{"hour", "server", "peer", "user", "protocol", "address", "port", "name", "connections",
		"sent_bytes", "received_bytes", "first", "last"}}
	for _, f := range page.Items {
		port := ""
		if f.Port != 0 {
			port = strconv.Itoa(f.Port)
		}
		rows = append(rows, []string{isoTime(f.Hour), f.ServerName, f.PeerName, f.Username, f.Protocol, f.Address, port,
			f.Name, strconv.FormatInt(f.Connections, 10), strconv.FormatInt(f.Sent, 10), strconv.FormatInt(f.Received, 10),
			isoTime(f.FirstAt), isoTime(f.LastAt)})
	}
	writeCSV(w, "authway-flows", rows, page.Total)
}

func (a *Admin) eventsCSV(w http.ResponseWriter, r *http.Request, who *identity) {
	page, err := a.core.EventsPage(filter(r, true), r.URL.Query().Get("type"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	rows := [][]string{{"at", "kind", "server", "peer", "user", "by", "from", "detail"}}
	for _, e := range page.Items {
		rows = append(rows, []string{isoTime(e.At), e.Kind, e.ServerName, e.PeerName, e.Username, e.By, e.Source, e.Detail})
	}
	writeCSV(w, "authway-events", rows, page.Total)
}

// writeCSV writes the header row and the rows. X-Row-Count and X-Total-Count say how many rows the file has and how
// many match: more when the file stops at core.MaxExport, which the web UI says.
func writeCSV(w http.ResponseWriter, name string, rows [][]string, total int) {
	stamp := time.Now().UTC().Format("20060102-1504")
	w.Header().Set("X-Row-Count", strconv.Itoa(len(rows)-1))
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + "-" + stamp + ".csv"}))
	var out strings.Builder
	for _, row := range rows {
		for index, cell := range row {
			if index > 0 {
				out.WriteByte(',')
			}
			out.WriteString(quoteCell(safeCell(cell)))
		}
		out.WriteString("\r\n")
	}
	w.Write([]byte(out.String()))
}

// quoteCell quotes a cell of RFC 4180 when it needs it: a comma, a quote, a line break, or a space at its edges
func quoteCell(text string) string {
	if text == "" || (!strings.ContainsAny(text, ",\"\r\n") && strings.TrimSpace(text) == text) {
		return text
	}
	return `"` + strings.ReplaceAll(text, `"`, `""`) + `"`
}

// safeCell keeps a spreadsheet from reading a cell as a formula: names, details and typed usernames come from
// outside. A cell that starts with a control character, or whose first character after spaces starts a formula
// (= + - @, and | for the commands of LibreOffice), starts with ' instead.
func safeCell(text string) string {
	if text == "" {
		return text
	}
	first := strings.TrimLeftFunc(text, unicode.IsSpace)
	if text[0] < ' ' || text[0] == 0x7f || first != "" && strings.ContainsRune("=+-@|", rune(first[0])) {
		return "'" + text
	}
	return text
}

func isoTime(unix int64) string {
	if unix == 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}
