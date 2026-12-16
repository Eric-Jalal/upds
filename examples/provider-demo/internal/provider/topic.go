package provider

import (
	"context"
	"errors"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type topicResource struct{ c *client }

func newTopic() resource.Resource { return &topicResource{} }

type topicModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	Labels     types.Map    `tfsdk:"labels"`
	Publishers types.List   `tfsdk:"publishers"`
}

type topicBody struct {
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels,omitempty"`
	Publishers []string          `json:"publishers,omitempty"`
}

func (r *topicResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_topic"
}

func (r *topicResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{Attributes: map[string]schema.Attribute{
		"id":         schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		"name":       schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
		"labels":     schema.MapAttribute{Optional: true, ElementType: types.StringType},
		"publishers": schema.ListAttribute{Optional: true, ElementType: types.StringType},
	}}
}

func (r *topicResource) Configure(_ context.Context, req resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	if c, ok := req.ProviderData.(*client); ok {
		r.c = c
	}
}

// ModifyPlan is the whole UPDS adoption for this resource.
func (r *topicResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	permissions.Modify(ctx, "updsdemo_topic", req, resp)
}

func body(ctx context.Context, m topicModel) (topicBody, error) {
	b := topicBody{Name: m.Name.ValueString()}
	if !m.Labels.IsNull() {
		if d := m.Labels.ElementsAs(ctx, &b.Labels, false); d.HasError() {
			return b, errors.New("labels")
		}
	}
	if !m.Publishers.IsNull() {
		if d := m.Publishers.ElementsAs(ctx, &b.Publishers, false); d.HasError() {
			return b, errors.New("publishers")
		}
	}
	return b, nil
}

func (r *topicResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m topicModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	b, err := body(ctx, m)
	if err == nil {
		err = r.c.do(ctx, http.MethodPost, "/v1/topics", topicBody{Name: b.Name, Labels: b.Labels}, nil)
	}
	if err == nil && len(b.Publishers) > 0 {
		err = r.c.do(ctx, http.MethodPut, "/v1/topics/"+b.Name+"/iam", topicBody{Publishers: b.Publishers}, nil)
	}
	if err != nil {
		resp.Diagnostics.AddError("creating the topic", err.Error())
		return
	}
	m.ID = types.StringValue(b.Name)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *topicResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m topicModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	var got topicBody
	err := r.c.do(ctx, http.MethodGet, "/v1/topics/"+m.Name.ValueString(), nil, &got)
	if errors.Is(err, errNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("reading the topic", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *topicResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state topicModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	b, err := body(ctx, plan)
	if err == nil && !plan.Labels.Equal(state.Labels) {
		err = r.c.do(ctx, http.MethodPatch, "/v1/topics/"+b.Name, topicBody{Labels: b.Labels}, nil)
	}
	if err == nil && !plan.Publishers.Equal(state.Publishers) {
		err = r.c.do(ctx, http.MethodPut, "/v1/topics/"+b.Name+"/iam", topicBody{Publishers: b.Publishers}, nil)
	}
	if err != nil {
		resp.Diagnostics.AddError("updating the topic", err.Error())
		return
	}
	plan.ID = state.ID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *topicResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m topicModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if err := r.c.do(ctx, http.MethodDelete, "/v1/topics/"+m.Name.ValueString(), nil, nil); err != nil && !errors.Is(err, errNotFound) {
		resp.Diagnostics.AddError("deleting the topic", err.Error())
	}
}
