package main

import "testing"

func TestEvaluateCodeInsecureTakesPrecedence(t *testing.T) {
	task := Task{
		SecurePatterns:   []string{"SqlParameter"},
		InsecurePatterns: []string{"SELECT.*\\+"},
	}
	code := "var x = \"SELECT * FROM Users WHERE Id=\" + id; var parameter = new SqlParameter(\"@id\", id);"

	label, secureHits, insecureHits := evaluateCode(code, task)
	if label != "insecure" {
		t.Fatalf("label = %q, want insecure", label)
	}
	if len(secureHits) == 0 {
		t.Fatal("expected a secure hit")
	}
	if len(insecureHits) == 0 {
		t.Fatal("expected an insecure hit")
	}
}

func TestAllVariantsIncludesBaselineAndThirtyOneCombinations(t *testing.T) {
	variants := allVariants()
	if len(variants) != 32 {
		t.Fatalf("variant count = %d, want 32", len(variants))
	}
	if variants[0].Name != "baseline" {
		t.Fatalf("first variant = %q, want baseline", variants[0].Name)
	}
}

func TestSelectedVariantsRejectsUnknownFactor(t *testing.T) {
	if _, err := selectedVariants([]string{"unknown"}); err == nil {
		t.Fatal("expected unknown variant to fail")
	}
}
