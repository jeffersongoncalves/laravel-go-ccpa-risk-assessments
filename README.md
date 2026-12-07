![Laravel Go CCPA Risk Assessments](banners/laravel-go-ccpa-risk-assessments.png)

# Laravel Go CCPA Risk Assessments

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-ccpa-risk-assessments?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ccpa-risk-assessments/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-ccpa-risk-assessments/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ccpa-risk-assessments/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-ccpa-risk-assessments?style=flat-square)](LICENSE.md)

CCPA/CPRA risk assessments (CCPA Regulations §§7150-7157) for [Laravel for Go](https://go.laravel.com): describe a processing activity's purpose and necessity, score its risks (likelihood x impact, 1 to 3, LINDDUN threats) before and after the safeguards, record the reviewers' opinion, approve it, review it at least every three years and record its submission to the California Privacy Protection Agency. `Candidates` lists the [laravel-go-ccpa-notices](https://github.com/jeffersongoncalves/laravel-go-ccpa-notices) activities that likely need one (§7150(b)).

Go port of [jeffersongoncalves/laravel-ccpa-risk-assessments](https://github.com/jeffersongoncalves/laravel-ccpa-risk-assessments).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-ccpa-risk-assessments
```

```go
import ccpariskassessments "github.com/jeffersongoncalves/laravel-go-ccpa-risk-assessments"

laravel.Options{
	Packages: []laravel.Package{
		ccpa.New(func(cfg *privacy.Config) { cfg.Models = ... }),
		ccpanotices.New(),
		ccpariskassessments.New(), // ccpa_risk_assessments migration + ccpa:risk-assessments
	},
}
```

| Env | Default | |
|---|---|---|
| `CCPA_RISK_ASSESSMENTS_REVIEW_MONTHS` | `36` | Months between reviews of an approved assessment (Regulations §7155) |

## Usage

```go
ra := ccpariskassessments.From(ctx)

a, err := ccpariskassessments.Draft(ctx, ccpariskassessments.Content{
	Title: "Precise location", ProcessingActivityID: &delivery.ID, Necessity: "...",
	Risks: []ccpariskassessments.Risk{
		ccpariskassessments.Risk{Title: "Location leak", Threat: ccpariskassessments.DataDisclosure, Likelihood: 2, Impact: 3}.
			Mitigated("Coarse location after delivery", 1, 3),
	},
})
a.HighestRisk(false) // high (2 x 3)
a.HighestRisk(true)  // medium, after the safeguards

ra.Approve(ctx, &a, "Privacy team")             // next review in 3 years
ccpariskassessments.Revise(ctx, &a, content)    // any edit sends it back to draft
ccpariskassessments.MarkSubmitted(ctx, &a)      // sent to the CPPA (§7157)
ccpariskassessments.DueForReview(ctx)
ccpariskassessments.Candidates(ctx)             // selling_sharing, sensitive_pi (§7150(b))
ccpariskassessments.Export(ctx, a)              // JSON-ready, each risk with level and residual_level
```

```bash
your-app ccpa:risk-assessments [--json]
```

Errors come back as `error` (a likelihood or impact outside 1 to 3, approving without risks, query errors). Differences from the PHP package: no facade; the review interval is months (env) or a `privacy.Period` in code.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
