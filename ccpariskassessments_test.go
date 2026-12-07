package ccpariskassessments_test

import (
	"encoding/json"
	"slices"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/jeffersongoncalves/laravel-go-ccpa"
	"github.com/jeffersongoncalves/laravel-go-ccpa-notices"
	"github.com/jeffersongoncalves/laravel-go-ccpa-risk-assessments"
	"github.com/jeffersongoncalves/laravel-go-privacy"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestScoresRisks(t *testing.T) {
	for _, c := range []struct {
		l, i int
		want ccpariskassessments.RiskLevel
	}{{1, 2, ccpariskassessments.Low}, {3, 1, ccpariskassessments.Medium}, {2, 3, ccpariskassessments.High}} {
		if got := must(ccpariskassessments.Score(c.l, c.i)); got != c.want {
			t.Errorf("%d x %d = %s", c.l, c.i, got)
		}
	}
	if _, err := ccpariskassessments.Score(4, 1); err == nil {
		t.Error("4 is out of range")
	}
}

func TestAssessmentLifecycleAndCandidates(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			ccpa.New(func(cfg *privacy.Config) {
				cfg.Models = []privacy.Model{
					{Name: "Customer", Table: "customers", Fields: []privacy.Field{
						ccpa.Describe(privacy.Field{Column: "location"}, ccpa.Details{Category: ccpa.Sensitive}),
					}},
					{Name: "Visitor", Table: "visitors", Fields: []privacy.Field{
						ccpa.Describe(privacy.Field{Column: "ad_id"}, ccpa.Details{Shared: true}),
					}},
				}
			}),
			ccpanotices.New(),
			ccpariskassessments.New(func(cfg *ccpariskassessments.Config) { cfg.ReviewEvery = privacy.Days(-1) }),
		},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	notices, risk := ccpanotices.From(ctx), ccpariskassessments.From(ctx)

	delivery := must(notices.Add(ctx, ccpanotices.Activity{Name: "Delivery", Purpose: "Deliver orders", Models: []string{"Customer"}}))
	must(notices.Add(ctx, ccpanotices.Activity{Name: "Ads", Purpose: "Cross-context behavioral advertising", Models: []string{"Visitor", "Customer"}}))
	must(notices.Add(ctx, ccpanotices.Activity{Name: "Billing", Purpose: "Invoices"}))

	found := must(ccpariskassessments.Candidates(ctx))
	if len(found) != 2 || found[0].Activity.Name != "Ads" || !slices.Equal(found[0].Reasons, []string{"selling_sharing", "sensitive_pi"}) ||
		found[1].Activity.Name != "Delivery" || !slices.Equal(found[1].Reasons, []string{"sensitive_pi"}) {
		t.Fatalf("candidates = %+v", found)
	}

	content := ccpariskassessments.Content{Title: "Precise location", ProcessingActivityID: &delivery.ID}
	a := must(ccpariskassessments.Draft(ctx, content))
	if risk.Approve(ctx, &a, "Privacy team") == nil {
		t.Error("no risks yet")
	}
	bad := content
	bad.Risks = []ccpariskassessments.Risk{{Title: "x", Likelihood: 0, Impact: 1}}
	if _, err := ccpariskassessments.Draft(ctx, bad); err == nil {
		t.Error("likelihood 0")
	}

	content.Risks = []ccpariskassessments.Risk{
		ccpariskassessments.Risk{Title: "Location leak", Threat: ccpariskassessments.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Coarse location after delivery", 1, 3),
	}
	ok(t, ccpariskassessments.Revise(ctx, &a, content))
	if must(a.HighestRisk(false)) != ccpariskassessments.High || must(a.HighestRisk(true)) != ccpariskassessments.Medium {
		t.Error("highest risk")
	}

	ok(t, risk.Approve(ctx, &a, "Privacy team"))
	if !a.IsApproved() || len(must(ccpariskassessments.DueForReview(ctx))) != 1 {
		t.Error("approved, review interval of -1 day")
	}
	if n := len(must(ccpariskassessments.Candidates(ctx))); n != 1 {
		t.Errorf("candidates = %d: delivery is assessed now", n)
	}

	ok(t, ccpariskassessments.MarkSubmitted(ctx, &a))
	var exported map[string]any
	ok(t, json.Unmarshal(must(json.Marshal(must(ccpariskassessments.Export(ctx, a)))), &exported))
	first := exported["risks"].([]any)[0].(map[string]any)
	if exported["processing_activity"] != "Delivery" || first["threat"] != "data_disclosure" || first["level"] != "high" ||
		exported["highest_residual_risk"] != "medium" || exported["submitted_at"] == nil {
		t.Errorf("exported = %v", exported)
	}
	client.Command("ccpa:risk-assessments").AssertSuccessful().
		AssertOutputContains("Precise location | approved (review due) | 1 risk(s) | highest residual medium").
		AssertOutputContains("No risk assessment for Ads: selling_sharing, sensitive_pi")

	content.ReviewerOpinion = "Ok"
	ok(t, ccpariskassessments.Revise(ctx, &a, content))
	if a.IsApproved() || a.ApprovedBy != nil {
		t.Errorf("edits send it back to draft: %+v", a)
	}
}
