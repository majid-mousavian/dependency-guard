// Author: Majid Mousavian Nezhadsadeghi
package typosquat

import "testing"

func BenchmarkAnalyze(b *testing.B) {
	targets, err := DefaultTargets()
	if err != nil {
		b.Fatal(err)
	}
	e := NewEngine(targets)
	names := []string{"lodash", "lodahs", "react-dom", "expres", "@types/node", "chalk"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Analyze(names[i%len(names)])
	}
}

func BenchmarkLevenshtein(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = Levenshtein("dependency-guard", "dependancy-gaurd")
	}
}

func BenchmarkJaroWinkler(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = JaroWinkler("dependency-guard", "dependency-gaurd")
	}
}
