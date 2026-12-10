// sialki-cloud is the HYBRID-mode cloud relay entrypoint. The relay
// itself is a Phase 2 deliverable; this binary currently reports its
// identity and exits without opening any network connection.
package main

import (
	"flag"
	"fmt"
)

func main() {
	version := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *version {
		fmt.Println("sialki-cloud 0.1.0")
		return
	}
	fmt.Println("sialki-cloud 0.1.0: HYBRID relay is scheduled for Phase 2; no network activity performed.")
}