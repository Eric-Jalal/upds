// Package provider is a minimal provider that adopts UPDS: it embeds its own permission
// declaration and reports it during plan.
package provider

import (
	"context"
	_ "embed"
	"net/http"
	"os"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/Eric-Jalal/upds/sdk"
	"github.com/Eric-Jalal/upds/sdk/tfframework"
)

// The bundle is made from ../../upds by `upds bundle` (go generate) and ships in the binary.
//
//go:generate upds bundle ../../upds -o upds.bundle
//go:embed upds.bundle
var bundle []byte

// permissions reports the declared permissions of every planned change.
var permissions = &tfframework.Plan{Declarations: sdk.MustLoad(bundle)}

type demoProvider struct{ version string }

// New returns the provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &demoProvider{version: version} }
}

func (p *demoProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "updsdemo"
	resp.Version = p.version
}

func (p *demoProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{Attributes: map[string]schema.Attribute{
		"endpoint": schema.StringAttribute{Optional: true, Description: "Demo cloud URL (UPDSDEMO_ENDPOINT)."},
		"token":    schema.StringAttribute{Optional: true, Sensitive: true, Description: "Bearer token (UPDSDEMO_TOKEN)."},
	}}
}

type providerModel struct {
	Endpoint types.String `tfsdk:"endpoint"`
	Token    types.String `tfsdk:"token"`
}

func (p *demoProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	endpoint, token := m.Endpoint.ValueString(), m.Token.ValueString()
	if endpoint == "" {
		endpoint = os.Getenv("UPDSDEMO_ENDPOINT")
	}
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8790"
	}
	if token == "" {
		token = os.Getenv("UPDSDEMO_TOKEN")
	}
	c := &client{base: endpoint, token: token, http: &http.Client{Timeout: 30 * time.Second}}
	// The identity check uses the provider's own credentials: the same identity that will apply.
	permissions.SetChecker(c)
	resp.ResourceData = c
}

func (p *demoProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newTopic}
}

func (p *demoProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }
