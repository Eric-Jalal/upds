package client

import (
	demo "google.golang.org/api/demo/v1"

	transport_tpg "github.com/hashicorp/terraform-provider-google/google/transport"
)

func NewClient(c *transport_tpg.Config, userAgent string) *demo.Service {
	return nil
}
