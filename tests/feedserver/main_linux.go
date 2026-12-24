// Isolated ARM64 lab only. The VM has no network card.
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"time"
)

func main() {
	if _, err := os.Stat("/lab.cpio.marker"); err != nil || os.Getppid() != 1 {
		panic("not a lab")
	}
	// Stock Plug-ins checks TCP connectivity to glconfig.general.track_ip:53.
	// Only acknowledge the connection in this VM. No DNS service is provided.
	check, err := net.Listen("tcp4", "127.0.0.1:53")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			conn, err := check.Accept()
			if err != nil {
				panic(err)
			}
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			conn.Read(make([]byte, 1))
			conn.Close()
		}
	}()
	server := http.Server{
		Addr:              "127.0.0.1:18080",
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name := path.Base(r.URL.Path)
			if r.URL.Path != "/voice/"+name || name == "." || name == ".." {
				http.NotFound(w, r)
				return
			}
			fmt.Println("Feed request:", name)
			http.ServeFile(w, r, "/feed/current/"+name)
		}),
	}
	panic(server.ListenAndServe())
}
