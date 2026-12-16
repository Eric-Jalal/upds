// Command terraform-provider-updsdemo is a demo provider that ships its own UPDS declaration.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/Eric-Jalal/upds/examples/provider-demo/internal/provider"
)

func main() {
	debug := flag.Bool("debug", false, "run with support for debuggers")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New("0.1.0"), providerserver.ServeOpts{
		Address: "registry.terraform.io/example/updsdemo",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
