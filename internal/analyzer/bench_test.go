// Author: Majid Mousavian Nezhadsadeghi
package analyzer

import "testing"

func BenchmarkAnalyzeBytes(b *testing.B) {
	rs, err := Default()
	if err != nil {
		b.Fatal(err)
	}
	content := "const cp = require('child_process');\n" +
		"cp.execSync('ls -la');\n" +
		"const payload = eval(atob('YWxlcnQoMSk='));\n" +
		"module.exports = payload;\n"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = rs.AnalyzeBytes(content, "index.js", ScopeBoth, 100)
	}
}

func BenchmarkMaxSeverity(b *testing.B) {
	findings := make([]Finding, 100)
	for i := range findings {
		findings[i] = Finding{Severity: SeverityMedium}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = MaxSeverity(findings)
	}
}
