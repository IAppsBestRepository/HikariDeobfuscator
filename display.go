package main

import (
	"fmt"
	"strings"
)

func PrintResults(result *DeobfResult) {
	w := 50
	top := borderStyle.Render("╭" + strings.Repeat("─", w) + "╮")
	bot := borderStyle.Render("╰" + strings.Repeat("─", w) + "╯")
	title := headerStyle.Render("✦ Hikari Deobfuscator")
	mid := borderStyle.Render("│") + "  " + title + strings.Repeat(" ", w-2-len("✦ Hikari Deobfuscator")) + borderStyle.Render("│")

	fmt.Println()
	fmt.Println(top)
	fmt.Println(mid)
	fmt.Println(bot)
	fmt.Println()

	fmt.Println("  " + labelStyle.Render("Input") + valueStyle.Render(result.InputFile))
	fmt.Println("  " + labelStyle.Render("Architecture") + valueStyle.Render(result.Arch))
	fmt.Println()

	sep := borderStyle.Render("  " + strings.Repeat("─", w))

	fmt.Println("  " + titleStyle.Render("Passes"))
	fmt.Println(sep)

	for _, p := range result.Passes {
		if p.Error != "" {
			fmt.Printf("    %s %s  %s  %s\n",
				passFail.Render("✗"),
				valueStyle.Render(fmt.Sprintf("%-22s", p.Name)),
				passFail.Render(truncate(p.Error, 30)),
				dimStyle.Render("--"))
		} else if !p.OK && p.Count == 0 {
			fmt.Printf("    %s %s  %s  %s\n",
				passSkip.Render("·"),
				dimStyle.Render(fmt.Sprintf("%-22s", p.Name)),
				dimStyle.Render("skipped"),
				dimStyle.Render("--"))
		} else {
			fmt.Printf("    %s %s  %s  %s\n",
				passOK.Render("✓"),
				valueStyle.Render(fmt.Sprintf("%-22s", p.Name)),
				accentStyle.Render(fmt.Sprintf("%-14s", itemCount(p.Count, p.Name))),
				dimStyle.Render(fmt.Sprintf("%.1fs", p.Elapsed)))
		}
	}

	fmt.Println()

	if len(result.Strings) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Decrypted Strings (%d)", len(result.Strings))))
		fmt.Println(sep)
		limit := 20
		if len(result.Strings) < limit {
			limit = len(result.Strings)
		}
		for _, s := range result.Strings[:limit] {
			addr := dimStyle.Render(fmt.Sprintf("0x%X", s.CStrVA))
			plain := truncate(s.Plaintext, 60)
			fmt.Printf("    %s  %s\n", addr, codeStyle.Render(fmt.Sprintf("%q", plain)))
		}
		if len(result.Strings) > 20 {
			fmt.Printf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.Strings)-20)))
		}
		fmt.Println()
	}

	if len(result.Constants) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Constants (%d)", len(result.Constants))))
		fmt.Println(sep)
		limit := 10
		if len(result.Constants) < limit {
			limit = len(result.Constants)
		}
		for _, c := range result.Constants[:limit] {
			addr := dimStyle.Render(fmt.Sprintf("0x%X", c.CallSiteVA))
			expr := accentStyle.Render(fmt.Sprintf("0x%X ^ 0x%X = 0x%X", c.EValue, c.KValue, c.Recovered))
			fmt.Printf("    %s  %s\n", addr, expr)
		}
		if len(result.Constants) > 10 {
			fmt.Printf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.Constants)-10)))
		}
		fmt.Println()
	}

	if len(result.IndBranch) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Indirect Branches (%d)", len(result.IndBranch))))
		fmt.Println(sep)
		limit := 10
		if len(result.IndBranch) < limit {
			limit = len(result.IndBranch)
		}
		for _, b := range result.IndBranch[:limit] {
			addr := dimStyle.Render(fmt.Sprintf("0x%X", b.BrVA))
			target := accentStyle.Render(fmt.Sprintf("→ 0x%X", b.TargetVA))
			fmt.Printf("    %s  %s\n", addr, target)
		}
		if len(result.IndBranch) > 10 {
			fmt.Printf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.IndBranch)-10)))
		}
		fmt.Println()
	}

	if len(result.CFGResults) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("CFF Recovered (%d functions)", len(result.CFGResults))))
		fmt.Println(sep)
		limit := 10
		if len(result.CFGResults) < limit {
			limit = len(result.CFGResults)
		}
		for _, c := range result.CFGResults[:limit] {
			addr := dimStyle.Render(fmt.Sprintf("0x%X", c.FuncVA))
			info := accentStyle.Render(fmt.Sprintf("%d cases, %d edges", len(c.Cases), len(c.Edges)))
			fmt.Printf("    %s  %s\n", addr, info)
		}
		if len(result.CFGResults) > 10 {
			fmt.Printf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.CFGResults)-10)))
		}
		fmt.Println()
	}

	if len(result.BCFGates) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("BCF Gates (%d)", len(result.BCFGates))))
		fmt.Println(sep)
		limit := 10
		if len(result.BCFGates) < limit {
			limit = len(result.BCFGates)
		}
		for _, g := range result.BCFGates[:limit] {
			addr := dimStyle.Render(fmt.Sprintf("0x%X", g.GateVA))
			info := accentStyle.Render(fmt.Sprintf("live 0x%X  dead 0x%X  (%.0f%%)", g.LiveArmVA, g.DeadArmVA, g.Confidence*100))
			fmt.Printf("    %s  %s\n", addr, info)
		}
		if len(result.BCFGates) > 10 {
			fmt.Printf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.BCFGates)-10)))
		}
		fmt.Println()
	}

	if len(result.FCOCalls) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("FCO Resolved Calls (%d)", len(result.FCOCalls))))
		fmt.Println(sep)
		limit := 10
		if len(result.FCOCalls) < limit {
			limit = len(result.FCOCalls)
		}
		for _, f := range result.FCOCalls[:limit] {
			addr := dimStyle.Render(fmt.Sprintf("0x%X", f.CallVA))
			call := accentStyle.Render(fmt.Sprintf("%s: %q", f.Kind, f.Symbol))
			fmt.Printf("    %s  %s\n", addr, call)
		}
		if len(result.FCOCalls) > 10 {
			fmt.Printf("    %s\n", dimStyle.Render(fmt.Sprintf("... and %d more", len(result.FCOCalls)-10)))
		}
		fmt.Println()
	}

	if len(result.AntiDebugSites) > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Anti-Debug Sites (%d)", len(result.AntiDebugSites))))
		fmt.Println(sep)
		counts := map[string]int{}
		for _, a := range result.AntiDebugSites {
			counts[a.Kind]++
		}
		for kind, n := range counts {
			fmt.Printf("    %s  %s\n",
				accentStyle.Render(fmt.Sprintf("%-20s", kind)),
				valueStyle.Render(fmt.Sprintf("%d", n)))
		}
		fmt.Println()
	}

	if result.AntiHookSites > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Anti-Hook Sites (%d)", result.AntiHookSites)))
		fmt.Println(sep)
		fmt.Println()
	}

	if result.EncryptedRegions > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Encrypted Regions Discovered (%d)", result.EncryptedRegions)))
		fmt.Println(sep)
		fmt.Println()
	}

	if result.DecryptionStubs > 0 {
		fmt.Println("  " + titleStyle.Render(fmt.Sprintf("Decryption Stubs Found (%d)", result.DecryptionStubs)))
		fmt.Println(sep)
		fmt.Println()
	}

	fmt.Println("  " + labelStyle.Render("Patches Applied") + successStyle.Render(fmt.Sprintf("%d", len(result.Patches))))

	if result.InputFile != "" {
		name := result.InputFile
		if idx := strings.LastIndex(name, "."); idx > 0 {
			name = name[:idx] + "_deobf" + name[idx:]
		} else {
			name = name + "_deobf"
		}
		fmt.Println("  " + labelStyle.Render("Output") + valueStyle.Render(name))
	}

	fmt.Println()
}

func PrintProgress(pass string, current, total int) {
	fmt.Printf("  %s %s\n",
		dimStyle.Render(fmt.Sprintf("[%s]", pass)),
		accentStyle.Render(fmt.Sprintf("%d/%d", current, total)))
}

func PrintPassStart(name string) {
	fmt.Printf("  %s %s\n",
		accentStyle.Render("→"),
		valueStyle.Render(fmt.Sprintf("Running %s...", name)))
}

func PrintPassDone(name string, count int, elapsed float64) {
	fmt.Printf("  %s %s: %s %s\n",
		successStyle.Render("✓"),
		valueStyle.Render(name),
		accentStyle.Render(fmt.Sprintf("%d items", count)),
		dimStyle.Render(fmt.Sprintf("(%.1fs)", elapsed)))
}

func PrintPassError(name string, err string) {
	fmt.Printf("  %s %s: %s\n",
		errorStyle.Render("✗"),
		valueStyle.Render(name),
		errorStyle.Render(err))
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func itemCount(count int, passName string) string {
	lower := strings.ToLower(passName)
	switch {
	case strings.Contains(lower, "string"):
		return fmt.Sprintf("%d strings", count)
	case strings.Contains(lower, "stub"):
		return fmt.Sprintf("%d stubs", count)
	case strings.Contains(lower, "constant"):
		return fmt.Sprintf("%d pairs", count)
	case strings.Contains(lower, "indirect"), strings.Contains(lower, "branch"):
		return fmt.Sprintf("%d resolved", count)
	case strings.Contains(lower, "cff"), strings.Contains(lower, "cfg"), strings.Contains(lower, "control"):
		return fmt.Sprintf("%d functions", count)
	case strings.Contains(lower, "bcf"), strings.Contains(lower, "bogus"), strings.Contains(lower, "gate"):
		return fmt.Sprintf("%d gates", count)
	case strings.Contains(lower, "fco"), strings.Contains(lower, "objc"):
		return fmt.Sprintf("%d calls", count)
	case strings.Contains(lower, "anti-debug"), strings.Contains(lower, "antidebug"):
		return fmt.Sprintf("%d sites", count)
	case strings.Contains(lower, "anti-hook"), strings.Contains(lower, "antihook"):
		return fmt.Sprintf("%d sites", count)
	case strings.Contains(lower, "encrypt"), strings.Contains(lower, "region"):
		return fmt.Sprintf("%d regions", count)
	default:
		return fmt.Sprintf("%d items", count)
	}
}
