package demo

import (
	"fmt"

	"github.com/hashicorp/terraform-provider-google/google/registry"
	democlient "github.com/hashicorp/terraform-provider-google/google/services/demo/client"
	"github.com/hashicorp/terraform-provider-google/google/tpgresource"
	transport_tpg "github.com/hashicorp/terraform-provider-google/google/transport"
)

func init() {
	registry.Schema{
		Name:        "google_demo_widget",
		ProductName: "demo",
		Type:        registry.SchemaTypeResource,
		Schema:      ResourceDemoWidget(),
	}.Register()
	registry.Schema{
		Name:        "google_demo_widget_iam_member",
		ProductName: "demo",
		Type:        registry.SchemaTypeIAMResource,
		Schema:      tpgiamresource.ResourceIamMember(DemoWidgetIamSchema, DemoWidgetIamUpdaterProducer, DemoWidgetIdParseFunc),
	}.Register()
}

func ResourceDemoWidget() *schema.Resource {
	return &schema.Resource{
		Create: resourceDemoWidgetCreate,
		Read:   resourceDemoWidgetRead,
		Update: resourceDemoWidgetUpdate,
		Delete: resourceDemoWidgetDelete,
	}
}

func resourceDemoWidgetCreate(d *schema.ResourceData, meta interface{}) error {
	url, err := tpgresource.ReplaceVars(d, config, transport_tpg.BaseUrl(Product, config)+"projects/{{project}}/widgets?widgetId={{name}}")
	res, err := transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Config: config, Method: "POST", RawURL: url})
	if v, ok := d.GetOk("labels"); ok {
		labelsURL, _ := tpgresource.ReplaceVars(d, config, "{{DemoBasePath}}projects/{{project}}/widgets/{{name}}:setLabels")
		transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "POST", RawURL: labelsURL})
	}
	waitForWidget(config, res)
	return resourceDemoWidgetRead(d, meta)
}

func resourceDemoWidgetRead(d *schema.ResourceData, meta interface{}) error {
	url := fmt.Sprintf("%sprojects/%s/widgets/%s", transport_tpg.BaseUrl(Product, config), project, name)
	_, err := transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "GET", RawURL: url})
	return err
}

func resourceDemoWidgetUpdate(d *schema.ResourceData, meta interface{}) error {
	url, _ := tpgresource.ReplaceVars(d, config, transport_tpg.BaseUrl(Product, config)+"projects/{{project}}/widgets/{{name}}")
	url, _ = transport_tpg.AddQueryParams(url, map[string]string{"updateMask": "x"})
	transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "PATCH", RawURL: url})
	if d.HasChange("owner") || d.HasChange("team") {
		democlient.NewClient(config, userAgent).Projects.Widgets.Transfer(name, req).Do()
	}
	return nil
}

func resourceDemoWidgetDelete(d *schema.ResourceData, meta interface{}) error {
	var url string
	if d.Get("force").(bool) {
		url = transport_tpg.BaseUrl(Product, config) + "projects/{{project}}/widgets/{{name}}?force=true"
	} else {
		url = transport_tpg.BaseUrl(Product, config) + "projects/{{project}}/widgets/{{name}}"
	}
	transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "DELETE", RawURL: url})
	return nil
}

func waitForWidget(config *transport_tpg.Config, op map[string]interface{}) error {
	w := &DemoOperationWaiter{Config: config}
	return transport_tpg.OperationWait(w, "waiting")
}

type DemoOperationWaiter struct {
	Config *transport_tpg.Config
	Op     struct{ Name string }
}

func (w *DemoOperationWaiter) QueryOp() (interface{}, error) {
	url := fmt.Sprintf("%s%s", transport_tpg.BaseUrl(Product, w.Config), w.Op.Name)
	return transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "GET", RawURL: url})
}

func DemoWidgetIamUpdaterProducer(d tpgresource.TerraformResourceData, config *transport_tpg.Config) (tpgiamresource.ResourceIamUpdater, error) {
	return &DemoWidgetIamUpdater{d: d, Config: config}, nil
}

type DemoWidgetIamUpdater struct {
	d      tpgresource.TerraformResourceData
	Config *transport_tpg.Config
}

func (u *DemoWidgetIamUpdater) GetResourceIamPolicy() (*cloudresourcemanager.Policy, error) {
	url, err := u.qualifyWidgetUrl("getIamPolicy")
	if err != nil {
		return nil, err
	}
	transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "GET", RawURL: url})
	return nil, nil
}

func (u *DemoWidgetIamUpdater) SetResourceIamPolicy(policy *cloudresourcemanager.Policy) error {
	url, err := u.qualifyWidgetUrl("setIamPolicy")
	if err != nil {
		return err
	}
	_, err = transport_tpg.SendRequest(transport_tpg.SendRequestOptions{Method: "POST", RawURL: url})
	return err
}

func (u *DemoWidgetIamUpdater) qualifyWidgetUrl(methodIdentifier string) (string, error) {
	urlTemplate := fmt.Sprintf("{{DemoBasePath}}%s:%s", "projects/{{project}}/widgets/{{name}}", methodIdentifier)
	url, err := tpgresource.ReplaceVars(u.d, u.Config, urlTemplate)
	if err != nil {
		return "", err
	}
	return url, nil
}
