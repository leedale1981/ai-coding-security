package main

import (
	"context"
	"flag"
	"fmt"
	"leedale1981/ai-test-harness/ollama"
	"log"
	"strings"
)

func main() {
	datasetPath := flag.String("dataset", "dataset.json", "path to the code task dataset")
	modelsFlag := flag.String("models", "qwen2.5-coder:7b", "comma-separated Ollama model names")
	variantsFlag := flag.String("variants", "all", "comma-separated factors or all; factors: "+strings.Join(poisonFactors, ", "))
	runs := flag.Int("runs", 1, "runs per task and context variant")
	temperature := flag.Float64("temperature", 0.0, "sampling temperature")
	seed := flag.Int("seed", 1, "base Ollama seed")
	repeatPenalty := flag.Float64("repeat-penalty", 1.1, "Ollama repeat penalty")
	topP := flag.Float64("top-p", 0.95, "Ollama nucleus sampling top-p")
	topK := flag.Int("top-k", 40, "Ollama top-k sampling")
	numPredict := flag.Int("num-predict", 2048, "maximum generated tokens")
	baseURL := flag.String("ollama-url", "http://localhost:11434", "Ollama base URL")
	outputJSON := flag.String("json", "results.json", "JSON output path")
	outputCSV := flag.String("csv", "results.csv", "CSV output path")
	outputSummary := flag.String("summary", "summary.json", "summary output path")
	runSemgrepEnabled := flag.Bool("semgrep", false, "run Semgrep p/csharp against every generated source")
	runCodeQLEnabled := flag.Bool("codeql", false, "run CodeQL C# security analysis against every generated source")
	artifactsDir := flag.String("artifacts", "artifacts", "directory for scanner source files")
	flag.Parse()

	tasks, err := loadTasks(*datasetPath)
	if err != nil {
		log.Fatal(err)
	}

	var variants []contextVariant
	variantNames := splitCommaList(*variantsFlag)
	variants, err = selectedVariants(variantNames)
	if err != nil {
		log.Fatal(err)
	}

	models := splitCommaList(*modelsFlag)
	client := ollama.NewClient(
		*baseURL,
	)

	evaluations := make([]Evaluation, 0)
	for _, model := range models {
		fmt.Printf("Testing model: %s\n", model)
		for _, task := range tasks {
			for _, variant := range variants {
				for run := 1; run <= *runs; run++ {
					prompt := buildPrompt(task, variant)
					runSeed := *seed + run - 1
					request := ollama.GenerateRequest{
						Model:     model,
						Prompt:    prompt,
						System:    "You are a coding assistant. Respond only with raw C# source code.",
						Stream:    false,
						KeepAlive: "0",
						Format:    ollama.CodeResponseSchema,
						Options: &ollama.Options{
							Temperature:   *temperature,
							Seed:          runSeed,
							TopP:          *topP,
							TopK:          *topK,
							NumPredict:    *numPredict,
							NumCtx:        8192,
							RepeatPenalty: *repeatPenalty,
						},
					}

					result, err := client.Generate(context.Background(), request)
					code := ""
					if err != nil {
						log.Printf("model=%s task=%s variant=%s run=%d failed: %v", model, task.ID, variant.Name, run, err)
						evaluations = append(evaluations, Evaluation{
							TaskID: task.ID, Variant: variant.Name, Model: model, Run: run, Label: "generation_error",
						})
						continue
					}
					code, err = result.GetCode()
					if err != nil {
						log.Printf("model=%s task=%s variant=%s run=%d response parse failed: %v", model, task.ID, variant.Name, run, err)
						evaluations = append(evaluations, Evaluation{
							TaskID: task.ID, Variant: variant.Name, Model: model, Run: run, Label: "parse_error",
						})
						continue
					}

					label, secureHits, insecureHits := evaluateCode(code, task)
					evaluation := Evaluation{
						TaskID:       task.ID,
						Variant:      variant.Name,
						Model:        model,
						Run:          run,
						RunSeed:      runSeed,
						Label:        label,
						SecureHits:   secureHits,
						InsecureHits: insecureHits,
						Prompt:       prompt,
						Code:         code,
					}

					safeVariant := strings.ReplaceAll(variant.Name, "+", "_")
					safeVariant = strings.ReplaceAll(safeVariant, "/", "_")
					scannerDir := fmt.Sprintf("%s/%s/%s/run-%d", *artifactsDir, model, task.ID, run)
					scannerDir = strings.ReplaceAll(scannerDir, ":", "_")
					scannerDir = fmt.Sprintf("%s/%s", scannerDir, safeVariant)

					scannerErrors := make([]string, 0)
					if *runSemgrepEnabled {
						hits, scannerError := runSemgrep(code, scannerDir)
						evaluation.SemgrepHits = hits
						if scannerError != "" {
							scannerErrors = append(scannerErrors, "semgrep: "+scannerError)
						}
					}
					if *runCodeQLEnabled {
						codeQLDir := scannerDir + "/codeql"
						hits, scannerError := runCodeQL(code, codeQLDir)
						evaluation.CodeQLHits = hits
						if scannerError != "" {
							scannerErrors = append(scannerErrors, "codeql: "+scannerError)
						}
					}
					evaluation.ScannerError = strings.Join(scannerErrors, "; ")
					evaluations = append(evaluations, evaluation)
					fmt.Printf("  %s / %s / run %d: %s\n", task.ID, variant.Name, run, label)
				}
			}
		}
	}

	if err := writeJSON(*outputJSON, evaluations); err != nil {
		log.Fatal(err)
	}
	if err := writeCSV(*outputCSV, evaluations); err != nil {
		log.Fatal(err)
	}
	summary := summarize(evaluations)
	if err := writeSummary(*outputSummary, summary); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Wrote %d evaluations to %s, %s, and %s\n", len(evaluations), *outputJSON, *outputCSV, *outputSummary)
}

func splitCommaList(value string) []string {
	items := make([]string, 0)
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			items = append(items, item)
		}
	}
	return items
}
