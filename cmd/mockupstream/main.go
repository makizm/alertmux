// Command mockupstream runs fake Microsoft login + Graph, Teams and Slack endpoints for local development.
//
//	go run ./cmd/mockupstream [port]
//
// See internal/mockupstream for how to point destinations at it. Posted chat payloads are printed to stdout.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/makizm/alertmux/internal/mockupstream"
)

func main() {
	port := "4010"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	m, err := mockupstream.Start("127.0.0.1:" + port)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Mock Microsoft identity + Graph, Teams and Slack on %s\n", m.URL)
	shown := 0
	for range time.Tick(500 * time.Millisecond) {
		posts := m.Chat()
		for ; shown < len(posts); shown++ {
			b, _ := json.Marshal(posts[shown].Body)
			s := string(b)
			if len(s) > 300 {
				s = s[:300]
			}
			fmt.Printf("[chat] %s %s\n", posts[shown].Path, s)
		}
	}
}
