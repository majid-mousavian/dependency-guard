// Author: Majid Mousavian Nezhadsadeghi

package scan

import (
	"fmt"

	"depguard/internal/report"
	"depguard/internal/version"
)

// Report converts a scan result into the serialisable report model.
func (r *Result) Report(mode string) *report.ScanReport {
	if mode == "" {
		mode = "offline"
	}
	out := &report.ScanReport{
		ToolVersion:    version.Version,
		Spec:           r.Spec,
		Package:        r.Resolved.Name,
		PackageVersion: r.Resolved.Version,
		Mode:           mode,
		Integrity:      r.IntegrityState,
		Decision:       r.Decision.Action,
		RiskScore:      r.Assessment.Score,
		RiskLevel:      r.Assessment.Level,
		Findings:       r.Findings,
		Reasons:        append([]string{}, r.Decision.Reasons...),
		Evidence:       append([]string{}, r.Assessment.Evidence...),
		Notes:          append([]string{}, r.Notes...),
		DurationMS:     r.DurationMS,
		Recommendation: recommendation(r),
	}
	if out.Findings == nil {
		out.Findings = []report.Finding{}
	}
	return out
}

func recommendation(r *Result) string {
	switch r.Decision.Action {
	case "BLOCK":
		return fmt.Sprintf("Do not install %s@%s. Review the evidence above, confirm the publisher through the registry, and prefer a known-good version.", r.Resolved.Name, r.Resolved.Version)
	case "WARN":
		return fmt.Sprintf("Review the findings before installing %s@%s. If the package is expected, continue with the controlled installation and keep lifecycle scripts disabled unless policy allows them.", r.Resolved.Name, r.Resolved.Version)
	default:
		return fmt.Sprintf("No blocking evidence was found for %s@%s. Continue with the controlled installation; remember that absence of evidence is not proof of safety.", r.Resolved.Name, r.Resolved.Version)
	}
}
