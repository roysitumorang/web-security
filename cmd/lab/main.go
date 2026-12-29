// Command lab runs the vulnerable training app on the loopback interface only.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/roysitumorang/web-security/internal/lab"
)

func main() {
	port := flag.Int("port", 8080, "lab port (always bound to 127.0.0.1)")
	internalPort := flag.Int("internal-port", 8081, "port of the fake internal service (lesson 7)")
	flag.Parse()

	dir, err := os.MkdirTemp("", "web-security-lab-")
	if err != nil {
		log.Fatal(err)
	}
	l, err := lab.New(dir)
	if err != nil {
		log.Fatal(err)
	}

	// There is no flag to change the host: this app must never be reachable
	// from another machine.
	go func() {
		log.Fatal(server(*internalPort, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintln(w, "INTERNAL-ONLY: fake cloud credentials")
		})).ListenAndServe())
	}()
	log.Printf("lab:      http://127.0.0.1:%d  (files in %s)", *port, dir)
	log.Printf("internal: http://127.0.0.1:%d", *internalPort)
	log.Fatal(server(*port, lab.Guard(l.Handler())).ListenAndServe())
}

// Lesson 12: a server without these timeouts can be held open by slow clients.
func server(port int, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", port),
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
