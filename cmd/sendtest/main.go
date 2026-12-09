// Command sendtest sends test messages to the relay over plain SMTP.
//
//	go run ./cmd/sendtest [-host 127.0.0.1] [-port 2525] [-from a@b] [-to x@y ...] [-user u -pass p] [-subject s]
//	                      [-sample plain|rich] [-attach file ...] [-inline image ...] [-name "Display Name"] [-out file.eml]
//
// -sample rich sends an HTML report with two embedded (cid:) images, a CSV and a PDF attachment.
// -attach adds files of your own (any sample). -inline embeds images of your own in the HTML body (cid:).
// -name sets the From display name. -out writes the MIME message to a file instead of sending it.
// With the mock upstream, recipients containing "throttle" or "denied" trigger 429/403.
package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"hash/crc32"
	"math"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

type attachment struct {
	filename, contentType, cid string
	data                       []byte
}

func png(width, height int, pixel func(x, y int) [3]byte) []byte {
	raw := make([]byte, 0, (width*3+1)*height)
	for y := 0; y < height; y++ {
		raw = append(raw, 0)
		for x := 0; x < width; x++ {
			p := pixel(x, y)
			raw = append(raw, p[:]...)
		}
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	zw.Write(raw)
	zw.Close()
	chunk := func(typ string, data []byte) []byte {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(data)))
		body := append([]byte(typ), data...)
		b.Write(body)
		binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(body))
		return b.Bytes()
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], uint32(width))
	binary.BigEndian.PutUint32(ihdr[4:], uint32(height))
	ihdr[8], ihdr[9] = 8, 2
	out := []byte{137, 80, 78, 71, 13, 10, 26, 10}
	out = append(out, chunk("IHDR", ihdr)...)
	out = append(out, chunk("IDAT", z.Bytes())...)
	return append(out, chunk("IEND", nil)...)
}

func pdf(text string) []byte {
	esc := strings.NewReplacer(`(`, `\(`, `)`, `\)`, `\`, `\\`).Replace(text)
	stream := fmt.Sprintf("BT /F1 14 Tf 72 720 Td (%s) Tj ET", esc)
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	out := "%PDF-1.4\n"
	var offsets []int
	for i, o := range objs {
		offsets = append(offsets, len(out))
		out += fmt.Sprintf("%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := len(out)
	out += fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offsets {
		out += fmt.Sprintf("%010d 00000 n \n", o)
	}
	out += fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return []byte(out)
}

type sample struct {
	subject, html, text string
	attachments         []attachment
}

func richSample() sample {
	load := func(x float64) float64 { return 60 + 35*math.Sin(x/40) + 10*math.Sin(x/7) }
	chart := png(480, 160, func(x, y int) [3]byte {
		if math.Abs(160-float64(y)-load(float64(x))) < 2 {
			return [3]byte{16, 124, 16}
		}
		if x%60 == 0 || y%40 == 0 {
			return [3]byte{225, 225, 225}
		}
		return [3]byte{250, 250, 250}
	})
	logo := png(48, 48, func(x, y int) [3]byte {
		if math.Hypot(float64(x-24), float64(y-24)) < 20 {
			return [3]byte{0, 90, 158}
		}
		return [3]byte{255, 255, 255}
	})
	var rows []string
	for h := 0; h < 24; h++ {
		rows = append(rows, fmt.Sprintf("%02d:00,%.0f,%.1f,%.1f", h, load(float64(h*20))+20, 230+math.Sin(float64(h))*3, 31+math.Cos(float64(h))))
	}
	html := `<!doctype html><html><head><style>td{padding:4px 8px}</style></head><body style="font-family:Segoe UI,Arial">
<span style="display:none">Rack 4 UPS: 2 events in the last 24 hours</span>
<img src="cid:logo@relay" alt="Contoso logo" width="48" height="48">
<h2>Daily UPS report — Rack 4</h2>
<p>Hello team,</p>
<p>The UPS in <b>Rack 4</b> switched to battery <b>twice</b> in the last 24 hours. Battery health is good, but
runtime at the current load is below the 15-minute target. Please review the load on PDU&nbsp;B.</p>
<table border="1" cellspacing="0">
<tr><th>Metric</th><th>Value</th></tr>
<tr><td>Battery charge</td><td>100%</td></tr>
<tr><td>Estimated runtime</td><td>12 min</td></tr>
<tr><td>Load</td><td>68%</td></tr>
<tr><td>Transfers to battery</td><td>2 (03:12, 14:47)</td></tr>
</table>
<p>Load over the last 24 hours:</p>
<p><img src="cid:chart@relay" alt="Load chart, last 24 hours" width="480" height="160"></p>
<ul><li>Full event log attached as CSV.</li><li>Monthly summary attached as PDF.</li></ul>
<p><a href="https://ups-rack4.contoso.local/status">Open the UPS dashboard</a></p>
<p style="color:#888">Sent by UPS Network Management Card 3 · ups-rack4.contoso.local</p>
</body></html>`
	return sample{
		subject: "Daily UPS report — Rack 4",
		html:    html,
		text:    "The UPS in Rack 4 switched to battery twice in the last 24 hours. Estimated runtime 12 min at 68% load.",
		attachments: []attachment{
			{filename: "logo.png", contentType: "image/png", cid: "logo@relay", data: logo},
			{filename: "load-24h.png", contentType: "image/png", cid: "chart@relay", data: chart},
			{filename: "ups-rack4-events.csv", contentType: "text/csv", data: []byte("time,load_pct,input_v,temp_c\n" + strings.Join(rows, "\n") + "\n")},
			{filename: "ups-rack4-monthly.pdf", contentType: "application/pdf", data: pdf("UPS Rack 4 - monthly summary (test document)")},
		},
	}
}

func b64Lines(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	var b bytes.Buffer
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return b.Bytes()
}

func part(w *multipart.Writer, h textproto.MIMEHeader, body []byte) {
	h.Set("Content-Transfer-Encoding", "base64")
	p, _ := w.CreatePart(h)
	p.Write(b64Lines(body))
}

// build assembles mixed( related( alternative(text, html), inline images ), attachments ).
func build(from, to, subject string, s sample) []byte {
	var files, inline []attachment
	for _, a := range s.attachments {
		if a.cid != "" {
			inline = append(inline, a)
		} else {
			files = append(files, a)
		}
	}
	var out bytes.Buffer
	mixed := multipart.NewWriter(&out)
	fmt.Fprintf(&out, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d@sendtest>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=%q\r\n\r\n",
		from, to, mime.QEncoding.Encode("utf-8", subject), time.Now().Format(time.RFC1123Z), time.Now().UnixNano(), mixed.Boundary())

	var rel bytes.Buffer
	related := multipart.NewWriter(&rel)
	var alt bytes.Buffer
	alternative := multipart.NewWriter(&alt)
	part(alternative, textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}, []byte(s.text))
	if s.html != "" {
		part(alternative, textproto.MIMEHeader{"Content-Type": {"text/html; charset=utf-8"}}, []byte(s.html))
	}
	alternative.Close()
	ap, _ := related.CreatePart(textproto.MIMEHeader{"Content-Type": {fmt.Sprintf("multipart/alternative; boundary=%q", alternative.Boundary())}})
	ap.Write(alt.Bytes())
	for _, a := range inline {
		part(related, textproto.MIMEHeader{
			"Content-Type": {a.contentType}, "Content-ID": {"<" + a.cid + ">"},
			"Content-Disposition": {mime.FormatMediaType("inline", map[string]string{"filename": a.filename})},
		}, a.data)
	}
	related.Close()
	rp, _ := mixed.CreatePart(textproto.MIMEHeader{"Content-Type": {fmt.Sprintf("multipart/related; boundary=%q", related.Boundary())}})
	rp.Write(rel.Bytes())
	for _, a := range files {
		part(mixed, textproto.MIMEHeader{
			"Content-Type":        {mime.FormatMediaType(a.contentType, map[string]string{"name": a.filename})},
			"Content-Disposition": {mime.FormatMediaType("attachment", map[string]string{"filename": a.filename})},
		}, a.data)
	}
	mixed.Close()
	return out.Bytes()
}

type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}
func (a plainAuth) Next([]byte, bool) ([]byte, error) { return nil, nil }

func main() {
	host := flag.String("host", "127.0.0.1", "relay host")
	port := flag.String("port", "2525", "relay SMTP port")
	from := flag.String("from", "scanner@contoso.com", "envelope and header sender")
	name := flag.String("name", "", "From display name")
	subject := flag.String("subject", "", "subject")
	kind := flag.String("sample", "plain", "plain or rich")
	out := flag.String("out", "", "write the message to this file instead of sending it")
	user := flag.String("user", "", "SMTP AUTH user")
	pass := flag.String("pass", "", "SMTP AUTH password")
	var to, attach, inlineImgs list
	flag.Var(&to, "to", "recipient (repeatable)")
	flag.Var(&attach, "attach", "file to attach (repeatable)")
	flag.Var(&inlineImgs, "inline", "image to embed in the HTML body (repeatable)")
	flag.Parse()
	if len(to) == 0 {
		to = list{"someone@contoso.com"}
	}

	s := sample{text: "Hello from cmd/sendtest"}
	if *kind == "rich" {
		s = richSample()
	}
	if len(inlineImgs) > 0 {
		var tags []string
		for i, p := range inlineImgs {
			data, err := os.ReadFile(p)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			cid := fmt.Sprintf("inline%d@send-test", i)
			ct := mime.TypeByExtension(filepath.Ext(p))
			s.attachments = append(s.attachments, attachment{filename: filepath.Base(p), contentType: ct, cid: cid, data: data})
			tags = append(tags, fmt.Sprintf(`<p><img src="cid:%s" alt="%s" style="max-width:100%%"></p>`, cid, filepath.Base(p)))
		}
		if s.html != "" {
			s.html = strings.Replace(s.html, "</body>", "<p>Screenshots:</p>\n"+strings.Join(tags, "\n")+"\n</body>", 1)
		} else {
			s.html = "<html><body><p>" + s.text + "</p>\n" + strings.Join(tags, "\n") + "\n</body></html>"
		}
	}
	for _, p := range attach {
		data, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ct := mime.TypeByExtension(filepath.Ext(p))
		if ct == "" {
			ct = "application/octet-stream"
		}
		s.attachments = append(s.attachments, attachment{filename: filepath.Base(p), contentType: ct, data: data})
	}
	subj := *subject
	if subj == "" {
		subj = s.subject
	}
	if subj == "" {
		subj = "Relay test " + time.Now().UTC().Format(time.RFC3339)
	}
	header := *from
	if *name != "" {
		header = (&mail.Address{Name: *name, Address: *from}).String()
	}
	msg := build(header, strings.Join(to, ", "), subj, s)

	if *out != "" {
		if err := os.WriteFile(*out, msg, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("wrote", *out)
		return
	}
	if err := send(net.JoinHostPort(*host, *port), *from, to, msg, *user, *pass); err != nil {
		fmt.Fprintln(os.Stderr, "FAILED", err)
		os.Exit(1)
	}
}

func send(addr, from string, to []string, msg []byte, user, pass string) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("sendtest.local"); err != nil {
		return err
	}
	if user != "" {
		if err := c.Auth(plainAuth{user, pass}); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r); err != nil {
			return err
		}
	}
	id, err := c.Text.Cmd("DATA")
	if err != nil {
		return err
	}
	c.Text.StartResponse(id)
	_, _, err = c.Text.ReadResponse(354)
	c.Text.EndResponse(id)
	if err != nil {
		return err
	}
	w := c.Text.DotWriter()
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	code, text, err := c.Text.ReadResponse(250)
	if err != nil {
		return err
	}
	fmt.Println(code, text)
	return c.Quit()
}
